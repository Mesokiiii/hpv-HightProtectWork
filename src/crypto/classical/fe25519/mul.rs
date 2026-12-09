//! Constant-time multiplication, squaring, and small-scalar multiply in GF(2^255 - 19).

use super::limbs::{Fe, MASK51};

#[inline(always)]
fn m(a: u64, b: u64) -> u128 {
    (a as u128) * (b as u128)
}

/// Carry-propagate five 128-bit limb accumulators modulo `2^255 - 19`.
/// Used by `mul_small` where `k` can be any `u64` up to `u64::MAX`.
#[inline(always)]
fn reduce_u128(t0: u128, t1: u128, t2: u128, t3: u128, t4: u128) -> Fe {
    let mut r0 = (t0 as u64) & MASK51;
    let t1 = t1 + (t0 >> 51);
    let mut r1 = (t1 as u64) & MASK51;
    let t2 = t2 + (t1 >> 51);
    let mut r2 = (t2 as u64) & MASK51;
    let t3 = t3 + (t2 >> 51);
    let r3 = (t3 as u64) & MASK51;
    let t4 = t4 + (t3 >> 51);
    let r4 = (t4 as u64) & MASK51;

    let wrap = (r0 as u128) + (t4 >> 51) * 19;
    r0 = (wrap as u64) & MASK51;
    r1 += (wrap >> 51) as u64;
    let c1 = r1 >> 51;
    r1 &= MASK51;
    r2 += c1;
    Fe([r0, r1, r2, r3, r4])
}

#[inline(always)]
fn finish_wrap(mut r0: u64, mut r1: u64, mut r2: u64, r3: u64, r4: u64, c4: u64) -> Fe {
    r0 += c4.wrapping_mul(19);
    r1 += r0 >> 51;
    r0 &= MASK51;
    r2 += r1 >> 51;
    r1 &= MASK51;
    Fe([r0, r1, r2, r3, r4])
}

impl Fe {
    /// Constant-time field multiplication `self * rhs (mod 2^255 - 19)`.
    /// Computes `b_i * 19` in `u64` (`limbs <= 2^53 => < 2^58`) for single `mul`/`mulx` codegen.
    #[inline(always)]
    pub fn mul(&self, rhs: &Fe) -> Fe {
        let [a0, a1, a2, a3, a4] = self.0;
        let [b0, b1, b2, b3, b4] = rhs.0;
        let (b1_19, b2_19) = (b1.wrapping_mul(19), b2.wrapping_mul(19));
        let (b3_19, b4_19) = (b3.wrapping_mul(19), b4.wrapping_mul(19));

        let t0 = m(a0, b0) + m(a1, b4_19) + m(a2, b3_19) + m(a3, b2_19) + m(a4, b1_19);
        let r0 = (t0 as u64) & MASK51;
        let t1 = ((t0 >> 51) as u64 as u128)
            + m(a0, b1) + m(a1, b0) + m(a2, b4_19) + m(a3, b3_19) + m(a4, b2_19);
        let r1 = (t1 as u64) & MASK51;
        let t2 = ((t1 >> 51) as u64 as u128)
            + m(a0, b2) + m(a1, b1) + m(a2, b0) + m(a3, b4_19) + m(a4, b3_19);
        let r2 = (t2 as u64) & MASK51;
        let t3 = ((t2 >> 51) as u64 as u128)
            + m(a0, b3) + m(a1, b2) + m(a2, b1) + m(a3, b0) + m(a4, b4_19);
        let r3 = (t3 as u64) & MASK51;
        let t4 = ((t3 >> 51) as u64 as u128)
            + m(a0, b4) + m(a1, b3) + m(a2, b2) + m(a3, b1) + m(a4, b0);
        let r4 = (t4 as u64) & MASK51;
        finish_wrap(r0, r1, r2, r3, r4, (t4 >> 51) as u64)
    }

    #[inline(always)]
    fn square_impl<const DOUBLE: bool>(&self) -> Fe {
        let [a0, a1, a2, a3, a4] = self.0;
        let (d0, d1, d2, d3) = (a0 << 1, a1 << 1, a2 << 1, a3 << 1);
        let (a3_19, a4_19) = (a3.wrapping_mul(19), a4.wrapping_mul(19));

        let mut t0 = m(a0, a0) + m(d1, a4_19) + m(d2, a3_19);
        if DOUBLE { t0 <<= 1; }
        let r0 = (t0 as u64) & MASK51;

        let mut t1 = m(d0, a1) + m(d2, a4_19) + m(a3, a3_19);
        if DOUBLE { t1 <<= 1; }
        t1 += (t0 >> 51) as u64 as u128;
        let r1 = (t1 as u64) & MASK51;

        let mut t2 = m(d0, a2) + m(a1, a1) + m(d3, a4_19);
        if DOUBLE { t2 <<= 1; }
        t2 += (t1 >> 51) as u64 as u128;
        let r2 = (t2 as u64) & MASK51;

        let mut t3 = m(d0, a3) + m(d1, a2) + m(a4, a4_19);
        if DOUBLE { t3 <<= 1; }
        t3 += (t2 >> 51) as u64 as u128;
        let r3 = (t3 as u64) & MASK51;

        let mut t4 = m(d0, a4) + m(d1, a3) + m(a2, a2);
        if DOUBLE { t4 <<= 1; }
        t4 += (t3 >> 51) as u64 as u128;
        let r4 = (t4 as u64) & MASK51;
        finish_wrap(r0, r1, r2, r3, r4, (t4 >> 51) as u64)
    }

    /// Constant-time field squaring `self^2 (mod 2^255 - 19)` using 15 products.
    #[inline(always)]
    pub fn square(&self) -> Fe {
        self.square_impl::<false>()
    }

    /// Constant-time doubled squaring `2 * self^2 (mod 2^255 - 19)` (fused reduction).
    #[inline(always)]
    pub fn square2(&self) -> Fe {
        self.square_impl::<true>()
    }

    /// Constant-time multiplication by a `u64` scalar `self * k (mod 2^255 - 19)`.
    #[inline(always)]
    pub fn mul_small(&self, k: u64) -> Fe {
        reduce_u128(
            m(self.0[0], k),
            m(self.0[1], k),
            m(self.0[2], k),
            m(self.0[3], k),
            m(self.0[4], k),
        )
    }

    /// Compute `self^(2^k)` via `k` repeated squarings (public `k`).
    #[inline(always)]
    pub fn pow2k(&self, k: u32) -> Fe {
        let mut r = *self;
        let mut i = 0;
        while i < k {
            r = r.square();
            i += 1;
        }
        r
    }
}
