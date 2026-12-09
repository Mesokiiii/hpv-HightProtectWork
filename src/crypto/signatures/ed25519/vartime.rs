//! Variable-time Strauss / Shamir wNAF double-scalar multiplication for public Ed25519 verify.
//! Computes `[a] * A + [b] * B` with a single shared doubling loop (~2.3x fewer field ops).
//! SECURITY: Variable-time — MUST ONLY be called on public verification inputs (`k`, `-A`, `s`).

use super::coords::{CachedPoint, ProjPoint};
use super::point::ExtPoint;
use super::tables::base_naf_table;

/// Computes the width-`W` Non-Adjacent Form (`2 <= W <= 7`) of a 256-bit little-endian scalar.
/// Every non-zero entry is odd in `[-(2^(W-1)-1), +(2^(W-1)-1)]`, with `W-1` zeros after each.
pub(crate) fn scalar_naf<const W: usize>(scalar: &[u8; 32]) -> [i8; 257] {
    let mut naf = [0i8; 257];
    let mut limbs = [0u64; 5];
    for i in 0..4 {
        let o = i * 8;
        limbs[i] = u64::from_le_bytes([
            scalar[o], scalar[o + 1], scalar[o + 2], scalar[o + 3],
            scalar[o + 4], scalar[o + 5], scalar[o + 6], scalar[o + 7],
        ]);
    }
    let width = 1u64 << W;
    let mask = width - 1;
    let half = width >> 1;

    let mut pos = 0usize;
    let mut carry = 0u64;
    while pos < 256 {
        let word = pos >> 6;
        let bit = pos & 63;
        let b = (limbs[word] >> bit) & 1;
        if ((b + carry) & 1) == 0 {
            carry = (b + carry) >> 1;
            pos += 1;
            continue;
        }
        let bits = if bit + W <= 64 {
            limbs[word] >> bit
        } else {
            (limbs[word] >> bit) | (limbs[word + 1] << (64 - bit))
        };
        let window = (bits & mask) + carry;
        if window < half {
            naf[pos] = window as i8;
            carry = 0;
        } else {
            naf[pos] = (window as i64 - width as i64) as i8;
            carry = 1;
        }
        pos += W;
    }
    if carry != 0 {
        naf[256] = 1;
    }
    naf
}

/// Computes `[a] * a_pt + [b] * B` using Strauss/Shamir's trick with wNAF-5 (`a_pt`) and
/// wNAF-7 (precomputed `B` table), sharing one doubling loop (`<= 256` doublings total).
pub fn vartime_double_scalarmult(a: &[u8; 32], a_pt: &ExtPoint, b: &[u8; 32]) -> ExtPoint {
    let a_naf = scalar_naf::<5>(a);
    let b_naf = scalar_naf::<7>(b);

    let a2 = CachedPoint::from_ext(&a_pt.double());
    let mut a_tbl = [CachedPoint::from_ext(a_pt); 8];
    let mut cur = *a_pt;
    for slot in a_tbl.iter_mut().skip(1) {
        cur = cur.add_cached(&a2).to_ext();
        *slot = CachedPoint::from_ext(&cur);
    }
    let b_tbl = base_naf_table();

    let mut i = 256usize;
    while a_naf[i] == 0 && b_naf[i] == 0 {
        if i == 0 {
            return ExtPoint::identity();
        }
        i -= 1;
    }

    let mut acc = ProjPoint::identity();
    loop {
        let mut comp = acc.double();
        let da = a_naf[i];
        let db = b_naf[i];
        if da != 0 {
            let ext = comp.to_ext();
            let idx = ((da.unsigned_abs() - 1) >> 1) as usize;
            comp = if da > 0 { ext.add_cached(&a_tbl[idx]) } else { ext.sub_cached(&a_tbl[idx]) };
        }
        if db != 0 {
            let ext = comp.to_ext();
            let idx = ((db.unsigned_abs() - 1) >> 1) as usize;
            comp = if db > 0 { ext.add_niels(&b_tbl[idx]) } else { ext.sub_niels(&b_tbl[idx]) };
        }
        if i == 0 {
            return comp.to_ext();
        }
        acc = comp.to_proj();
        i -= 1;
    }
}
