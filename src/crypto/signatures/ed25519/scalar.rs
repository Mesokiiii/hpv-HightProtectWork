//! Constant-time Ed25519 scalar arithmetic modulo L.
//! L = 2^252 + 27742317777372353535851937790883648493 (4x64 CIOS Montgomery).

use crate::lowlevel::memory::Zeroize;

const L: [u64; 4] = [
    0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0x0000000000000000, 0x1000000000000000,
];
/// `R = 2^256 mod L`.
const R: [u64; 4] = [
    0xd6ec31748d98951d, 0xc6ef5bf4737dcf70, 0xfffffffffffffffe, 0x0fffffffffffffff,
];
/// `R^2 = 2^512 mod L`.
const R2: [u64; 4] = [
    0xa40611e3449c0f01, 0xd00e1ba768859347, 0xceec73d217f5be65, 0x0399411b7c309a3d,
];
/// `-L^(-1) mod 2^64`.
const L_INV: u64 = 0xd2b51da312547e1b;

#[inline(always)]
fn from_le(bytes: &[u8; 32]) -> [u64; 4] {
    let mut limbs = [0u64; 4];
    for i in 0..4 {
        let o = i * 8;
        limbs[i] = u64::from_le_bytes([
            bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3],
            bytes[o + 4], bytes[o + 5], bytes[o + 6], bytes[o + 7],
        ]);
    }
    limbs
}

#[inline(always)]
fn to_le(limbs: [u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&limbs[i].to_le_bytes());
    }
    out
}

#[inline(always)]
fn sub_4(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 as u64) + (b2 as u64);
    }
    (out, borrow)
}

#[inline(always)]
fn cond_sub_l(x: [u64; 4]) -> [u64; 4] {
    let (diff, borrow) = sub_4(x, L);
    let mask = 0u64.wrapping_sub(borrow);
    [
        (diff[0] & !mask) | (x[0] & mask),
        (diff[1] & !mask) | (x[1] & mask),
        (diff[2] & !mask) | (x[2] & mask),
        (diff[3] & !mask) | (x[3] & mask),
    ]
}

#[inline(always)]
fn add_mod_l(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut sum = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = (a[i] as u128) + (b[i] as u128) + carry;
        sum[i] = s as u64;
        carry = s >> 64;
    }
    cond_sub_l(sum)
}

/// CIOS Montgomery product `a * b * 2^(-256) mod L` in `[0, L)` (requires `b < L`).
fn mont_mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut t = [0u64; 5];
    for i in 0..4 {
        let mut c = 0u128;
        for j in 0..4 {
            let p = (t[j] as u128) + (a[i] as u128) * (b[j] as u128) + c;
            t[j] = p as u64;
            c = p >> 64;
        }
        let s = (t[4] as u128) + c;
        t[4] = s as u64;
        let t5 = (s >> 64) as u64;

        let q = t[0].wrapping_mul(L_INV);
        let mut rc = ((t[0] as u128) + (q as u128) * (L[0] as u128)) >> 64;
        for j in 1..4 {
            let p = (t[j] as u128) + (q as u128) * (L[j] as u128) + rc;
            t[j - 1] = p as u64;
            rc = p >> 64;
        }
        let rs = (t[4] as u128) + rc;
        t[3] = rs as u64;
        t[4] = t5 + ((rs >> 64) as u64);
    }
    let out = cond_sub_l([t[0], t[1], t[2], t[3]]);
    t.zeroize();
    out
}

/// Reduces a 512-bit little-endian integer modulo `L` into canonical 32-byte form.
pub fn reduce_64(input: &[u8; 64]) -> [u8; 32] {
    let mut lo_b = [0u8; 32];
    let mut hi_b = [0u8; 32];
    lo_b.copy_from_slice(&input[..32]);
    hi_b.copy_from_slice(&input[32..]);
    let (mut lo_w, mut hi_w) = (from_le(&lo_b), from_le(&hi_b));
    let (mut lo, mut hi) = (mont_mul(lo_w, R), mont_mul(hi_w, R2));
    let mut sum = add_mod_l(lo, hi);
    let out = to_le(sum);
    lo_b.zeroize(); hi_b.zeroize(); lo_w.zeroize(); hi_w.zeroize();
    lo.zeroize(); hi.zeroize(); sum.zeroize();
    out
}

/// Computes `(a * b + c) mod L` for arbitrary 256-bit little-endian scalars.
pub fn mul_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let (mut a_w, mut b_w, mut c_w) = (from_le(a), from_le(b), from_le(c));
    let mut a_red = mont_mul(a_w, R);
    let mut b_mont = mont_mul(b_w, R2);
    let mut ab = mont_mul(a_red, b_mont);
    let mut c_red = mont_mul(c_w, R);
    let mut sum = add_mod_l(ab, c_red);
    let out = to_le(sum);
    a_w.zeroize(); b_w.zeroize(); c_w.zeroize();
    a_red.zeroize(); b_mont.zeroize(); ab.zeroize(); c_red.zeroize(); sum.zeroize();
    out
}

/// Returns `true` iff the 256-bit little-endian scalar `s` is strictly `< L`.
#[inline]
pub fn is_canonical(s: &[u8; 32]) -> bool {
    sub_4(from_le(s), L).1 == 1
}
