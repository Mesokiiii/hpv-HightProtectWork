//! Field inversion, `pow22523`, and `sqrt_ratio_i` for GF(2^255 - 19).

use super::limbs::Fe;

impl Fe {
    /// Shared optimal addition chain computing `(self^(2^250 - 1), self^11)`.
    fn pow22501(&self) -> (Fe, Fe) {
        let t0 = self.square(); // 2
        let t1 = t0.square().square(); // 8
        let t2 = self.mul(&t1); // 9
        let t3 = t0.mul(&t2); // 11
        let t4 = t3.square(); // 22
        let t5 = t2.mul(&t4); // 31 = 2^5 - 1

        let t6 = t5.pow2k(5).mul(&t5); // 2^10 - 1
        let t7 = t6.pow2k(10).mul(&t6); // 2^20 - 1
        let t8 = t7.pow2k(20).mul(&t7); // 2^40 - 1
        let t9 = t8.pow2k(10).mul(&t6); // 2^50 - 1
        let t10 = t9.pow2k(50).mul(&t9); // 2^100 - 1
        let t11 = t10.pow2k(100).mul(&t10); // 2^200 - 1
        let t12 = t11.pow2k(50).mul(&t9); // 2^250 - 1

        (t12, t3)
    }

    /// Compute `self^((p - 5) / 8) = self^(2^252 - 3)` in constant time.
    #[inline]
    pub fn pow22523(&self) -> Fe {
        #[cfg(target_arch = "x86_64")]
        if super::bmi2::is_bmi2_adx_available() {
            return unsafe { super::bmi2::invert::pow22523_fe_bmi2(self) };
        }
        let (t12, _) = self.pow22501();
        t12.pow2k(2).mul(self)
    }

    /// Constant-time Fermat inversion `self^(p - 2) = self^(2^255 - 21)`.
    /// Maps `0` to `0` as required by RFC 7748.
    #[inline]
    pub fn invert(&self) -> Fe {
        #[cfg(target_arch = "x86_64")]
        if super::bmi2::is_bmi2_adx_available() {
            return unsafe { super::bmi2::invert::invert_fe_bmi2(self) };
        }
        let (t12, t3) = self.pow22501();
        t12.pow2k(5).mul(&t3)
    }

    /// Constant-time inverse square root ratio `sqrt_ratio_i(u, v)` (RFC 9496 / Ed25519).
    ///
    /// Returns `(was_square, r)` where `r` is always non-negative (`r.is_negative() == 0`):
    /// - `(1, 0)` if `u == 0` (including `v == 0`)
    /// - `(0, 0)` if `u != 0` and `v == 0`
    /// - `(1, sqrt(u / v))` if `u / v` is a square in `GF(p)`
    /// - `(0, sqrt(i * u / v))` if `u / v` is a non-square in `GF(p)`
    pub fn sqrt_ratio_i(u: &Fe, v: &Fe) -> (u8, Fe) {
        sqrt_ratio_i(u, v)
    }
}

/// Free-function alias for [`Fe::sqrt_ratio_i`].
pub fn sqrt_ratio_i(u: &Fe, v: &Fe) -> (u8, Fe) {
    let v3 = v.square().mul(v);
    let v7 = v3.square().mul(v);
    let mut r = u.mul(&v3).mul(&u.mul(&v7).pow22523());

    let check = v.mul(&r.square());
    let i = Fe::SQRT_M1;

    let u_neg = u.neg();
    let u_neg_i = u_neg.mul(&i);

    let correct_sign_sqrt = check.ct_eq(u);
    let flipped_sign_sqrt = check.ct_eq(&u_neg);
    let flipped_sign_sqrt_i = check.ct_eq(&u_neg_i);

    let r_prime = r.mul(&i);
    let use_r_prime = flipped_sign_sqrt | flipped_sign_sqrt_i;
    r.ct_assign(&r_prime, use_r_prime);

    let r_is_neg = r.is_negative();
    let r_neg = r.neg();
    r.ct_assign(&r_neg, r_is_neg);

    let was_square = correct_sign_sqrt | flipped_sign_sqrt;
    (was_square, r)
}
