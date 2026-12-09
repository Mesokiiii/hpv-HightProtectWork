//! 4x64-bit multiplication (`mulx`+`adcx`+`adox` asm) and small-scalar multiply for `Fe64`.

use core::arch::x86_64::_addcarry_u64;

use super::arith::Fe64;
use super::mul_asm::fe64_mul_adx;

#[inline(always)]
fn mul_wide(a: u64, b: u64) -> (u64, u64) {
    let p = (a as u128) * (b as u128);
    (p as u64, (p >> 64) as u64)
}

impl Fe64 {
    /// Constant-time 4x64-bit field multiplication `self * rhs (mod 2^256 - 38)`
    /// via compact `#[inline(never)]` BMI2+ADX inline assembly (`mulx`/`adcx`/`adox`).
    ///
    /// # Safety
    /// Caller must ensure the running x86_64 CPU supports `bmi2` and `adx`.
    #[inline(always)]
    pub unsafe fn mul(self, rhs: Fe64) -> Fe64 {
        Fe64(fe64_mul_adx(&self.0, &rhs.0))
    }

    /// Multiply by small constant `k` (`k <= 2^56`, e.g. `121_665` or `9`).
    #[inline(always)]
    pub fn mul_small(self, k: u64) -> Fe64 {
        let (mut r0, h0) = mul_wide(self.0[0], k);
        let (l1, h1) = mul_wide(self.0[1], k);
        let (l2, h2) = mul_wide(self.0[2], k);
        let (l3, h3) = mul_wide(self.0[3], k);

        let (mut r1, mut r2, mut r3) = (0u64, 0u64, 0u64);
        let mut c = _addcarry_u64(0, h0, l1, &mut r1);
        c = _addcarry_u64(c, h1, l2, &mut r2);
        c = _addcarry_u64(c, h2, l3, &mut r3);
        let top = h3 + (c as u64);

        let mut c = _addcarry_u64(0, r0, top * 38, &mut r0);
        c = _addcarry_u64(c, r1, 0, &mut r1);
        c = _addcarry_u64(c, r2, 0, &mut r2);
        c = _addcarry_u64(c, r3, 0, &mut r3);
        r0 = r0.wrapping_add(0u64.wrapping_sub(c as u64) & 38);
        Fe64([r0, r1, r2, r3])
    }
}
