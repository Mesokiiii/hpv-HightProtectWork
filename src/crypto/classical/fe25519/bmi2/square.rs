//! 4x64-bit squaring (14 `mulx` + dual `adcx`/`adox`) and looped `pow2k` for `Fe64`.

use super::arith::Fe64;
use super::square_asm::{fe64_sq_adx, fe64_sq_n_adx};

impl Fe64 {
    /// Constant-time 4x64-bit field squaring `self^2 (mod 2^256 - 38)` via compact
    /// `#[inline(never)]` BMI2+ADX inline assembly.
    ///
    /// # Safety
    /// Caller must ensure the running x86_64 CPU supports `bmi2` and `adx`.
    #[inline(always)]
    pub unsafe fn square(self) -> Fe64 {
        Fe64(fe64_sq_adx(&self.0))
    }

    /// Compute `self^(2^k)` via `k` chained squarings inside a single BMI2+ADX loop (public `k`).
    ///
    /// # Safety
    /// Caller must ensure the running x86_64 CPU supports `bmi2` and `adx`.
    #[inline(always)]
    pub unsafe fn pow2k(mut self, k: u32) -> Fe64 {
        fe64_sq_n_adx(&mut self.0, k);
        self
    }
}
