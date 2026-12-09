//! L1d-resident SWAR LZ4 block encoder (`[u16; 4096]` stack hash table, zero heap alloc).

use crate::lowlevel::bits::endian::{load_u32_le, load_u64_le, store_u16_le, store_u64_le};
use crate::lowlevel::compress::{CompressError, MIN_COMPRESS_LEN};

const HASH_SIZE: usize = 4096;
const HASH_MASK: usize = HASH_SIZE - 1;
const HASH_MULT: u64 = 2_654_435_761;
const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MF_LIMIT: usize = 12;

/// Multiplicative 4-byte sequence hash mapped into `[0, 4096)`.
#[inline(always)]
fn hash4(val: u32) -> usize {
    (((val as u64).wrapping_mul(HASH_MULT)) >> 20) as usize & HASH_MASK
}

/// 64-bit SWAR match extension comparing 8 bytes per cycle via `XOR` + `trailing_zeros`.
#[inline(always)]
fn extend_match(src: &[u8], mut a: usize, mut b: usize, limit: usize) -> usize {
    let start = b;
    while b + 8 <= limit {
        let diff = load_u64_le(&src[a..]) ^ load_u64_le(&src[b..]);
        if diff != 0 {
            return (b - start) + (diff.trailing_zeros() as usize >> 3);
        }
        a += 8;
        b += 8;
    }
    if b + 4 <= limit && load_u32_le(&src[a..]) == load_u32_le(&src[b..]) {
        a += 4;
        b += 4;
    }
    while b < limit && src[a] == src[b] {
        a += 1;
        b += 1;
    }
    b - start
}

/// Writes an LZ4 extended length sequence (`255, ..., rem`).
#[inline(always)]
fn write_ext_len(out: &mut [u8], mut op: usize, mut rem: usize) -> Result<usize, CompressError> {
    if out.len() - op < (rem / 255) + 1 {
        return Err(CompressError::OutputTooSmall);
    }
    while rem >= 255 {
        out[op] = 255;
        op += 1;
        rem -= 255;
    }
    out[op] = rem as u8;
    Ok(op + 1)
}

/// Emits one complete LZ4 sequence: token, lit-ext, literals, offset, match-ext.
#[inline(always)]
fn emit_sequence(
    src: &[u8], anchor: usize, lit_len: usize, offset: u16, ml: usize, out: &mut [u8], mut op: usize,
) -> Result<usize, CompressError> {
    if op >= out.len() {
        return Err(CompressError::OutputTooSmall);
    }
    let ml_code = ml - MIN_MATCH;
    out[op] = ((lit_len.min(15) as u8) << 4) | (ml_code.min(15) as u8);
    op += 1;
    if lit_len >= 15 {
        op = write_ext_len(out, op, lit_len - 15)?;
    }
    if out.len() - op < lit_len + 2 {
        return Err(CompressError::OutputTooSmall);
    }
    if lit_len <= 8 && op + 8 <= out.len() && anchor + 8 <= src.len() {
        store_u64_le(&mut out[op..], load_u64_le(&src[anchor..]));
    } else if lit_len <= 16 && op + 16 <= out.len() && anchor + 16 <= src.len() {
        store_u64_le(&mut out[op..], load_u64_le(&src[anchor..]));
        store_u64_le(&mut out[op + 8..], load_u64_le(&src[anchor + 8..]));
    } else if lit_len > 0 {
        out[op..op + lit_len].copy_from_slice(&src[anchor..anchor + lit_len]);
    }
    op += lit_len;
    store_u16_le(&mut out[op..], offset);
    op += 2;
    if ml_code >= 15 {
        op = write_ext_len(out, op, ml_code - 15)?;
    }
    Ok(op)
}

/// Emits the mandatory trailing literal-only LZ4 sequence.
fn emit_last_literals(lits: &[u8], out: &mut [u8], mut op: usize) -> Result<usize, CompressError> {
    let lit_len = lits.len();
    if op >= out.len() {
        return Err(CompressError::OutputTooSmall);
    }
    out[op] = (lit_len.min(15) as u8) << 4;
    op += 1;
    if lit_len >= 15 {
        op = write_ext_len(out, op, lit_len - 15)?;
    }
    if out.len() - op < lit_len {
        return Err(CompressError::OutputTooSmall);
    }
    out[op..op + lit_len].copy_from_slice(lits);
    Ok(op + lit_len)
}

/// Compresses `src` into raw LZ4 block format in `out`, returning bytes written.
/// Aborts with [`CompressError::OutputTooSmall`] only if actual output exceeds `out`.
pub fn compress_block(src: &[u8], out: &mut [u8]) -> Result<usize, CompressError> {
    if src.is_empty() { return Ok(0); }
    if src.len() < MIN_COMPRESS_LEN { return emit_last_literals(src, out, 0); }
    // 8 KiB stack-resident L1d hash table storing modular low 16-bit positions.
    let mut table = [0u16; HASH_SIZE];
    table[hash4(load_u32_le(src))] = 0;

    let (match_limit, mf_limit) = (src.len() - LAST_LITERALS, src.len() - MF_LIMIT);
    let (mut ip, mut anchor, mut op, mut miss_count) = (1usize, 0usize, 0usize, 0usize);
    while ip <= mf_limit {
        let cur = load_u32_le(&src[ip..]);
        let h = hash4(cur);
        let prev_lo = table[h];
        table[h] = ip as u16;
        let delta = (ip as u16).wrapping_sub(prev_lo) as usize;
        if delta == 0 || delta > ip || load_u32_le(&src[ip - delta..]) != cur {
            ip += 1 + (miss_count >> 6);
            miss_count += 1;
            continue;
        }
        let mut cand = ip - delta;
        while ip > anchor && cand > 0 && src[ip - 1] == src[cand - 1] {
            ip -= 1;
            cand -= 1;
        }
        let ml = MIN_MATCH + extend_match(src, cand + MIN_MATCH, ip + MIN_MATCH, match_limit);
        op = emit_sequence(src, anchor, ip - anchor, (ip - cand) as u16, ml, out, op)?;
        ip += ml;
        anchor = ip;
        miss_count = 0;
        if ip <= mf_limit {
            table[hash4(load_u32_le(&src[ip - 2..]))] = (ip - 2) as u16;
        }
    }
    emit_last_literals(&src[anchor..], out, op)
}
