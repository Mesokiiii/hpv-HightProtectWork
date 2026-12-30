//! x86_64 BMI2/ADX 4x64-bit constant-time RFC 7748 X25519 Montgomery ladder.

use crate::crypto::classical::fe25519::bmi2::{invert::invert_fe64, Fe64};
use crate::lowlevel::Zeroize;

use super::ladder::clamp_scalar;

/// Curve25519 Montgomery ladder constant `a24 = (486662 - 2) / 4 = 121665`.
const A24: u64 = 121_665;

/// Curve25519 basepoint u-coordinate (`u = 9`).
const BASEPOINT_FE64: Fe64 = Fe64([9, 0, 0, 0]);

#[inline(always)]
unsafe fn ladder_core<const BASEPOINT: bool>(scalar: &[u8; 32], x_1: Fe64) -> [u8; 32] {
    let mut k = clamp_scalar(scalar);
    let (mut x_2, mut z_2, mut x_3, mut z_3) = (Fe64::ONE, Fe64::ZERO, x_1, Fe64::ONE);
    let (mut a, mut aa, mut b, mut bb, mut e) = (Fe64::ZERO, Fe64::ZERO, Fe64::ZERO, Fe64::ZERO, Fe64::ZERO);
    let (mut c, mut d, mut da, mut cb, mut diff_sq) = (Fe64::ZERO, Fe64::ZERO, Fe64::ZERO, Fe64::ZERO, Fe64::ZERO);
    let mut swap: u8 = 0;

    let mut t: usize = 255;
    while t > 0 {
        t -= 1;
        let k_t = (k[t >> 3] >> (t & 7)) & 1;
        swap ^= k_t;
        Fe64::ct_swap_pair(&mut x_2, &mut x_3, &mut z_2, &mut z_3, swap);
        swap = k_t;

        a = x_2.add(z_2);
        aa = a.square();
        b = x_2.sub(z_2);
        bb = b.square();
        e = aa.sub(bb);
        c = x_3.add(z_3);
        d = x_3.sub(z_3);
        da = d.mul(a);
        cb = c.mul(b);

        x_3 = da.add(cb).square();
        diff_sq = da.sub(cb).square();
        z_3 = if BASEPOINT { diff_sq.mul_small(9) } else { x_1.mul(diff_sq) };
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_small(A24)));
    }

    Fe64::ct_swap_pair(&mut x_2, &mut x_3, &mut z_2, &mut z_3, swap);
    let out = x_2.mul(invert_fe64(z_2)).to_bytes();

    k.zeroize(); x_2.zeroize(); z_2.zeroize(); x_3.zeroize(); z_3.zeroize();
    a.zeroize(); aa.zeroize(); b.zeroize(); bb.zeroize(); e.zeroize();
    c.zeroize(); d.zeroize(); da.zeroize(); cb.zeroize(); diff_sq.zeroize();
    out
}

/// BMI2/ADX-accelerated RFC 7748 X25519 scalar multiplication `X25519(scalar, u_coord)`.
///
/// # Safety
/// Caller must ensure the running CPU supports `bmi2` and `adx`.
#[target_feature(enable = "bmi2,adx")]
pub unsafe fn x25519_scalarmult_bmi2(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let x_1 = Fe64::from_bytes(u_coord);
    ladder_core::<false>(scalar, x_1)
}

/// BMI2/ADX-accelerated RFC 7748 X25519 basepoint multiplication `X25519(scalar, 9)`.
///
/// # Safety
/// Caller must ensure the running CPU supports `bmi2` and `adx`.
#[target_feature(enable = "bmi2,adx")]
pub unsafe fn x25519_base_bmi2(scalar: &[u8; 32]) -> [u8; 32] {
    ladder_core::<true>(scalar, BASEPOINT_FE64)
}
