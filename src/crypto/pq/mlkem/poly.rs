//! Polynomial arithmetic in `R_q = Z_3329[X] / (X^256 + 1)` with runtime AVX2 dispatch.

use crate::lowlevel::memory::Zeroize;

use super::codec::{poly_compress_d5, poly_decompress_d5, poly_from_msg, poly_to_msg};
use super::ntt::{inv_ntt, inv_ntt_tomont, ntt};
use super::params::{barrett_reduce, csubq, fqmul, MONT_SQ, N, POLY_COMP_D5_BYTES};

/// Cache-line-aligned ring polynomial with 256 signed 16-bit coefficients.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Poly(pub [i16; N]);

impl Default for Poly {
    #[inline]
    fn default() -> Self {
        Self::zero()
    }
}

impl Zeroize for Poly {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Poly {
    /// Zero polynomial.
    #[inline]
    pub const fn zero() -> Self {
        Self([0i16; N])
    }

    /// Coefficient-wise addition `self += rhs` (no modular reduction).
    #[inline]
    pub fn add(&mut self, rhs: &Self) {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            unsafe { super::avx2::poly_add_avx2(&mut self.0, &rhs.0) };
            return;
        }
        for i in 0..N {
            self.0[i] += rhs.0[i];
        }
    }

    /// Coefficient-wise subtraction `self -= rhs` (no modular reduction).
    #[inline]
    pub fn sub(&mut self, rhs: &Self) {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            unsafe { super::avx2::poly_sub_avx2(&mut self.0, &rhs.0) };
            return;
        }
        for i in 0..N {
            self.0[i] -= rhs.0[i];
        }
    }

    /// Centered Barrett reduction of all coefficients into `[-1664, 1664]`.
    #[inline]
    pub fn reduce(&mut self) {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            unsafe { super::avx2::poly_barrett_reduce_avx2(&mut self.0) };
            return;
        }
        for c in self.0.iter_mut() {
            *c = barrett_reduce(*c);
        }
    }

    /// Branchless canonical reduction of all coefficients into `[0, q-1]`.
    #[inline]
    pub fn csubq(&mut self) {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            unsafe { super::avx2::poly_csubq_avx2(&mut self.0) };
            return;
        }
        for c in self.0.iter_mut() {
            *c = csubq(*c);
        }
    }

    /// Multiply every coefficient by `R = 2^16 (mod q)` (cancels a single `R^-1` factor).
    #[inline]
    pub fn to_mont(&mut self) {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            unsafe { super::avx2::poly_tomont_avx2(&mut self.0) };
            return;
        }
        for c in self.0.iter_mut() {
            *c = fqmul(*c, MONT_SQ);
        }
    }

    /// In-place forward NTT (FIPS 203 Algorithm 9).
    #[inline]
    pub fn ntt(&mut self) {
        ntt(&mut self.0);
    }

    /// In-place exact mathematical inverse NTT (FIPS 203 Algorithm 10).
    #[inline]
    pub fn inv_ntt(&mut self) {
        inv_ntt(&mut self.0);
    }

    /// In-place inverse NTT fused with `* R (mod q)` to cancel `basemul` `R^-1`.
    #[inline]
    pub fn inv_ntt_tomont(&mut self) {
        inv_ntt_tomont(&mut self.0);
    }

    /// Constant-time `Decompress_1(ByteDecode_1(msg))`: maps each bit to `0` or `(q+1)/2 = 1665`.
    #[inline]
    pub fn from_msg(msg: &[u8; 32]) -> Self {
        poly_from_msg(msg)
    }

    /// Constant-time `ByteEncode_1(Compress_1(self))` recovering a 32-byte message.
    #[inline]
    pub fn to_msg(&self) -> [u8; 32] {
        poly_to_msg(self)
    }

    /// Constant-time `ByteEncode_5(Compress_5(self))` producing 160 bytes (ciphertext `c2`).
    #[inline]
    pub fn compress_d5(&self, out: &mut [u8; POLY_COMP_D5_BYTES]) {
        poly_compress_d5(self, out);
    }

    /// Exact `Decompress_5(ByteDecode_5(src))` reconstructing a polynomial from 160 bytes.
    #[inline]
    pub fn decompress_d5(src: &[u8; POLY_COMP_D5_BYTES]) -> Self {
        poly_decompress_d5(src)
    }
}
