//! RFC 7748 constant-time X25519 Montgomery ladder with BMI2/ADX runtime dispatch.

use crate::crypto::classical::fe25519::Fe;
use crate::lowlevel::{ct_mask_u64, Zeroize};

/// Curve25519 Montgomery ladder constant `a24 = (486662 - 2) / 4 = 121665`.
const A24: u64 = 121_665;

/// `2 * p` limb constants for lazy branchless subtraction (limbs stay `< 3 * 2^51 < 2^53`).
const P2_0: u64 = 2 * ((1u64 << 51) - 19);
const P2_1: u64 = 2 * ((1u64 << 51) - 1);

/// Curve25519 basepoint u-coordinate (`u = 9`, little-endian).
const BASEPOINT_U: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Apply RFC 7748 section 5 scalar clamping (`decodeScalar25519`).
#[inline(always)]
pub fn clamp_scalar(scalar: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

#[inline(always)]
fn add_lazy(a: &Fe, b: &Fe) -> Fe {
    Fe([
        a.0[0] + b.0[0],
        a.0[1] + b.0[1],
        a.0[2] + b.0[2],
        a.0[3] + b.0[3],
        a.0[4] + b.0[4],
    ])
}

#[inline(always)]
fn sub_lazy(a: &Fe, b: &Fe) -> Fe {
    Fe([
        (a.0[0] + P2_0) - b.0[0],
        (a.0[1] + P2_1) - b.0[1],
        (a.0[2] + P2_1) - b.0[2],
        (a.0[3] + P2_1) - b.0[3],
        (a.0[4] + P2_1) - b.0[4],
    ])
}

#[inline(always)]
fn ct_swap_pair(x2: &mut Fe, x3: &mut Fe, z2: &mut Fe, z3: &mut Fe, choice: u8) {
    let mask = ct_mask_u64(choice);
    let mut i = 0;
    while i < 5 {
        let dx = mask & (x2.0[i] ^ x3.0[i]);
        x2.0[i] ^= dx;
        x3.0[i] ^= dx;
        let dz = mask & (z2.0[i] ^ z3.0[i]);
        z2.0[i] ^= dz;
        z3.0[i] ^= dz;
        i += 1;
    }
}

fn ladder_portable<const BASEPOINT: bool>(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut k = clamp_scalar(scalar);
    let x_1 = Fe::from_bytes(u_coord);
    let (mut x_2, mut z_2, mut x_3, mut z_3) = (Fe::ONE, Fe::ZERO, x_1, Fe::ONE);
    let (mut a, mut aa, mut b, mut bb, mut e) = (Fe::ZERO, Fe::ZERO, Fe::ZERO, Fe::ZERO, Fe::ZERO);
    let (mut c, mut d, mut da, mut cb, mut diff_sq) = (Fe::ZERO, Fe::ZERO, Fe::ZERO, Fe::ZERO, Fe::ZERO);
    let mut swap: u8 = 0;

    let mut t: usize = 255;
    while t > 0 {
        t -= 1;
        let k_t = (k[t >> 3] >> (t & 7)) & 1;
        swap ^= k_t;
        ct_swap_pair(&mut x_2, &mut x_3, &mut z_2, &mut z_3, swap);
        swap = k_t;

        a = add_lazy(&x_2, &z_2);
        aa = a.square();
        b = sub_lazy(&x_2, &z_2);
        bb = b.square();
        e = sub_lazy(&aa, &bb);
        c = add_lazy(&x_3, &z_3);
        d = sub_lazy(&x_3, &z_3);
        da = d.mul(&a);
        cb = c.mul(&b);

        x_3 = add_lazy(&da, &cb).square();
        diff_sq = sub_lazy(&da, &cb).square();
        z_3 = if BASEPOINT { diff_sq.mul_small(9) } else { x_1.mul(&diff_sq) };
        x_2 = aa.mul(&bb);
        z_2 = e.mul(&add_lazy(&aa, &e.mul_small(A24)));
    }

    ct_swap_pair(&mut x_2, &mut x_3, &mut z_2, &mut z_3, swap);
    let out = x_2.mul(&z_2.invert()).to_bytes();

    k.zeroize(); x_2.zeroize(); z_2.zeroize(); x_3.zeroize(); z_3.zeroize();
    a.zeroize(); aa.zeroize(); b.zeroize(); bb.zeroize(); e.zeroize();
    c.zeroize(); d.zeroize(); da.zeroize(); cb.zeroize(); diff_sq.zeroize();
    out
}

/// Portable 5x51-bit RFC 7748 scalar multiplication (used on non-BMI2/ADX CPUs & parity tests).
pub(crate) fn x25519_scalarmult_portable(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    ladder_portable::<false>(scalar, u_coord)
}

/// Portable 5x51-bit RFC 7748 basepoint multiplication (used on non-BMI2/ADX CPUs & parity tests).
pub(crate) fn x25519_base_portable(scalar: &[u8; 32]) -> [u8; 32] {
    ladder_portable::<true>(scalar, &BASEPOINT_U)
}

/// Constant-time RFC 7748 X25519 scalar multiplication `X25519(scalar, u_coord)`.
///
/// Dispatches to the 4x64-bit BMI2/ADX Montgomery ladder when supported, falling back
/// to the 5x51-bit portable ladder on older CPUs. Zeroizes secret state before returning.
pub fn x25519_scalarmult(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    #[cfg(target_arch = "x86_64")]
    if crate::crypto::classical::fe25519::bmi2::is_bmi2_adx_available() {
        return unsafe { super::ladder_bmi2::x25519_scalarmult_bmi2(scalar, u_coord) };
    }
    x25519_scalarmult_portable(scalar, u_coord)
}

/// Constant-time RFC 7748 basepoint scalar multiplication `X25519(scalar, 9)`.
#[inline]
pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    #[cfg(target_arch = "x86_64")]
    if crate::crypto::classical::fe25519::bmi2::is_bmi2_adx_available() {
        return unsafe { super::ladder_bmi2::x25519_base_bmi2(scalar) };
    }
    x25519_base_portable(scalar)
}
