//! x86_64 BMI2/ADX 4x64-bit radix-2^64 arithmetic for `GF(2^255 - 19)`.
//!
//! Represents field elements modulo `2^256 - 38` (`2^256 == 38 mod p`) in four
//! full 64-bit limbs, cutting 64x64->128 multiplies by ~36% vs 5x51-bit radix
//! and enabling dual-carry `mulx`/`adcx`/`adox` codegen inside BMI2/ADX callers.

pub mod arith;
pub mod encode;
pub mod invert;
pub mod mul;
#[cfg(target_arch = "x86_64")]
pub mod mul_asm;
pub mod square;
#[cfg(target_arch = "x86_64")]
pub mod square_asm;

pub use arith::Fe64;

/// Returns `true` iff the running x86_64 CPU supports both BMI2 (`mulx`) and ADX (`adcx`/`adox`).
#[inline]
pub fn is_bmi2_adx_available() -> bool {
    crate::lowlevel::arch::cpu_features().bmi2 && crate::lowlevel::arch::has_adx()
}
