//! BMI2/ADX 4x64-bit Fermat inversion and `pow22523` for `GF(2^255 - 19)`.

use crate::crypto::classical::fe25519::limbs::Fe;

use super::arith::Fe64;

/// Shared optimal addition chain computing `(x^(2^250 - 1), x^11)` in 4x64-bit limbs.
/// Kept `#[inline(never)]` so all 4 callers share one tiny L1i-resident chain.
///
/// # Safety
/// Caller must ensure the CPU supports `bmi2` and `adx`.
#[target_feature(enable = "bmi2,adx")]
#[inline(never)]
unsafe fn pow22501(x: Fe64) -> (Fe64, Fe64) {
    let t0 = x.square(); // 2
    let t1 = t0.pow2k(2); // 8
    let t2 = x.mul(t1); // 9
    let t3 = t0.mul(t2); // 11
    let t4 = t3.square(); // 22
    let t5 = t2.mul(t4); // 31 = 2^5 - 1

    let t6 = t5.pow2k(5).mul(t5); // 2^10 - 1
    let t7 = t6.pow2k(10).mul(t6); // 2^20 - 1
    let t8 = t7.pow2k(20).mul(t7); // 2^40 - 1
    let t9 = t8.pow2k(10).mul(t6); // 2^50 - 1
    let t10 = t9.pow2k(50).mul(t9); // 2^100 - 1
    let t11 = t10.pow2k(100).mul(t10); // 2^200 - 1
    let t12 = t11.pow2k(50).mul(t9); // 2^250 - 1

    (t12, t3)
}

/// 4x64-bit Fermat inversion `x^(2^255 - 21)` for use inside BMI2/ADX callers.
///
/// # Safety
/// Caller must ensure the CPU supports `bmi2` and `adx`.
#[inline(always)]
pub unsafe fn invert_fe64(x: Fe64) -> Fe64 {
    let (t12, t3) = pow22501(x);
    t12.pow2k(5).mul(t3)
}

/// 4x64-bit `x^(2^252 - 3)` for use inside BMI2/ADX callers.
///
/// # Safety
/// Caller must ensure the CPU supports `bmi2` and `adx`.
#[inline(always)]
pub unsafe fn pow22523_fe64(x: Fe64) -> Fe64 {
    let (t12, _) = pow22501(x);
    t12.pow2k(2).mul(x)
}

/// BMI2/ADX-accelerated Fermat inversion `fe^(2^255 - 21)` for 5x51-bit `Fe`.
///
/// # Safety
/// Caller must ensure the CPU supports `bmi2` and `adx`.
#[target_feature(enable = "bmi2,adx")]
pub unsafe fn invert_fe_bmi2(fe: &Fe) -> Fe {
    invert_fe64(Fe64::from_fe(fe)).to_fe()
}

/// BMI2/ADX-accelerated `fe^(2^252 - 3)` for 5x51-bit `Fe` (Ed25519 `sqrt_ratio_i`).
///
/// # Safety
/// Caller must ensure the CPU supports `bmi2` and `adx`.
#[target_feature(enable = "bmi2,adx")]
pub unsafe fn pow22523_fe_bmi2(fe: &Fe) -> Fe {
    pow22523_fe64(Fe64::from_fe(fe)).to_fe()
}
