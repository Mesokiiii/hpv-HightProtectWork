//! Bounds-checked, 64-bit word-accelerated LZ4 block decoder (zero `unsafe`).

use crate::lowlevel::bits::endian::{load_u16_le, load_u32_le, load_u64_le, store_u32_le, store_u64_le};
use crate::lowlevel::compress::CompressError;

/// Smallest multiple of `offset` that is `>= 8` for overlapping short offsets `2..=7`.
const SHORT_PERIODS: [usize; 8] = [0, 1, 8, 9, 8, 10, 12, 14];

#[inline(always)]
fn read_ext_len(src: &[u8], mut ip: usize, mut base: usize) -> Result<(usize, usize), CompressError> {
    loop {
        let b = *src.get(ip).ok_or(CompressError::CorruptStream)? as usize;
        ip += 1;
        base = base.checked_add(b).ok_or(CompressError::CorruptStream)?;
        if b != 255 { return Ok((base, ip)); }
    }
}

#[inline(always)]
fn copy8(out: &mut [u8], s: usize, d: usize) { let w = load_u64_le(&out[s..]); store_u64_le(&mut out[d..], w); }

#[inline(always)]
fn copy4(out: &mut [u8], s: usize, d: usize) { let w = load_u32_le(&out[s..]); store_u32_le(&mut out[d..], w); }

/// Copies a verified match of `match_len >= 4` bytes from `out[op - offset..]` to `out[op..]`.
#[inline(always)]
fn copy_match(out: &mut [u8], op: usize, offset: usize, match_len: usize) {
    let (src_pos, end) = (op - offset, op + match_len);
    if offset >= 8 {
        if match_len <= 16 {
            if match_len >= 8 {
                copy8(out, src_pos, op);
                if match_len > 8 {
                    copy8(out, src_pos + match_len - 8, end - 8);
                }
            } else {
                copy4(out, src_pos, op);
                copy4(out, src_pos + match_len - 4, end - 4);
            }
            return;
        }
        if offset >= match_len {
            out.copy_within(src_pos..src_pos + match_len, op);
            return;
        }
        let (mut s, mut d) = (src_pos, op);
        while d + 8 <= end {
            copy8(out, s, d);
            s += 8;
            d += 8;
        }
        if d < end {
            copy8(out, end - 8 - offset, end - 8);
        }
        return;
    }
    if offset == 1 {
        let fill_byte = out[op - 1];
        out[op..end].fill(fill_byte);
        return;
    }
    let period = SHORT_PERIODS[offset];
    let warm_end = (op + (period - offset)).min(end);
    let mut d = op;
    while d < warm_end {
        out[d] = out[d - offset];
        d += 1;
    }
    if d == end {
        return;
    }
    let mut s = d - period;
    while d + 8 <= end {
        copy8(out, s, d);
        s += 8;
        d += 8;
    }
    while d < end {
        out[d] = out[s];
        s += 1;
        d += 1;
    }
}

/// Decompresses a raw LZ4 block from `src` into `out`, returning uncompressed bytes written.
pub fn decompress_block(src: &[u8], out: &mut [u8]) -> Result<usize, CompressError> {
    if src.is_empty() {
        return Ok(0);
    }
    let (src_len, out_len) = (src.len(), out.len());
    let (mut ip, mut op) = (0usize, 0usize);

    while ip < src_len {
        let token = src[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            (lit_len, ip) = read_ext_len(src, ip, lit_len)?;
        }
        let lit_ip_end = ip.checked_add(lit_len).ok_or(CompressError::CorruptStream)?;
        if lit_ip_end > src_len {
            return Err(CompressError::CorruptStream);
        }
        let lit_op_end = op.checked_add(lit_len).ok_or(CompressError::OutputTooSmall)?;
        if lit_op_end > out_len {
            return Err(CompressError::OutputTooSmall);
        }
        if lit_len == 0 {
            // Skip speculative 8/16-byte copy so trailing compressed bytes are not copied past `op`.
        } else if lit_len <= 8 && ip + 8 <= src_len && op + 8 <= out_len {
            store_u64_le(&mut out[op..], load_u64_le(&src[ip..]));
        } else if lit_len <= 16 && ip + 16 <= src_len && op + 16 <= out_len {
            store_u64_le(&mut out[op..], load_u64_le(&src[ip..]));
            store_u64_le(&mut out[op + 8..], load_u64_le(&src[ip + 8..]));
        } else {
            out[op..lit_op_end].copy_from_slice(&src[ip..lit_ip_end]);
        }
        ip = lit_ip_end;
        op = lit_op_end;

        if ip == src_len {
            return if (token & 0x0F) == 0 { Ok(op) } else { Err(CompressError::CorruptStream) };
        }
        if ip + 2 > src_len {
            return Err(CompressError::CorruptStream);
        }
        let offset = load_u16_le(&src[ip..]) as usize;
        ip += 2;
        if offset == 0 || offset > op {
            return Err(CompressError::CorruptStream);
        }
        let mut match_len = (token & 0x0F) as usize + 4;
        if (token & 0x0F) == 15 {
            (match_len, ip) = read_ext_len(src, ip, match_len)?;
        }
        let match_op_end = op.checked_add(match_len).ok_or(CompressError::OutputTooSmall)?;
        if match_op_end > out_len {
            return Err(CompressError::OutputTooSmall);
        }
        copy_match(out, op, offset, match_len);
        op = match_op_end;
    }
    Ok(op)
}
