//! Rank-4 polynomial vector (`PolyVec`) operations for ML-KEM-1024 (`k = 4`).

use crate::lowlevel::memory::Zeroize;

use super::codec::{
    poly_compress_d11, poly_decompress_d11, poly_from_bytes_12, poly_from_bytes_12_checked,
    poly_to_bytes_12,
};
use super::ntt::poly_basemul_scalar;
use super::params::{
    barrett_reduce, K, N, POLYVEC_BYTES, POLYVEC_COMP_D11_BYTES, POLY_BYTES, POLY_COMP_D11_BYTES,
};
use super::poly::Poly;

/// Cache-line-aligned rank-4 polynomial vector for ML-KEM-1024.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolyVec(pub [Poly; K]);

impl Default for PolyVec {
    #[inline]
    fn default() -> Self { Self::zero() }
}

impl Zeroize for PolyVec {
    #[inline]
    fn zeroize(&mut self) { for p in self.0.iter_mut() { p.zeroize(); } }
}

#[inline(always)]
pub(crate) fn chunk_ref<const S: usize>(buf: &[u8], i: usize) -> &[u8; S] {
    (&buf[i * S..(i + 1) * S]).try_into().unwrap()
}

#[inline(always)]
pub(crate) fn chunk_mut<const S: usize>(buf: &mut [u8], i: usize) -> &mut [u8; S] {
    (&mut buf[i * S..(i + 1) * S]).try_into().unwrap()
}

impl PolyVec {
    /// Zero vector of 4 polynomials.
    #[inline]
    pub const fn zero() -> Self { Self([Poly::zero(); K]) }

    /// Apply forward NTT to all 4 polynomials in a single AVX2 transition.
    #[inline]
    pub fn ntt(&mut self) {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            unsafe { super::avx2::polyvec_ntt_avx2(self) };
            return;
        }
        for p in self.0.iter_mut() { p.ntt(); }
    }

    /// Apply exact mathematical inverse NTT to all 4 polynomials.
    #[inline]
    pub fn inv_ntt(&mut self) {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            unsafe { super::avx2::polyvec_inv_ntt_avx2(self) };
            return;
        }
        for p in self.0.iter_mut() { p.inv_ntt(); }
    }

    /// Portable scalar inner product in NTT domain followed by centered Barrett reduction.
    pub(crate) fn pointwise_acc_scalar(a: &Self, b: &Self) -> Poly {
        let (mut acc, mut tmp) = (Poly::zero(), Poly::zero());
        poly_basemul_scalar(&mut acc.0, &a.0[0].0, &b.0[0].0);
        for k in 1..K {
            poly_basemul_scalar(&mut tmp.0, &a.0[k].0, &b.0[k].0);
            for j in 0..N { acc.0[j] += tmp.0[j]; }
        }
        for c in acc.0.iter_mut() { *c = barrett_reduce(*c); }
        acc
    }

    /// Inner product in NTT domain: `sum_{i=0..4} basemul(a[i], b[i])`, reduced via Barrett.
    #[inline]
    pub fn pointwise_acc_montgomery(a: &Self, b: &Self) -> Poly {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            return unsafe { super::avx2::polyvec_pointwise_acc_avx2(a, b) };
        }
        Self::pointwise_acc_scalar(a, b)
    }

    /// Component-wise vector addition `self += rhs`.
    #[inline]
    pub fn add(&mut self, rhs: &Self) { for i in 0..K { self.0[i].add(&rhs.0[i]); } }

    /// Apply centered Barrett reduction to all 4 polynomials.
    #[inline]
    pub fn reduce(&mut self) { for p in self.0.iter_mut() { p.reduce(); } }

    /// Compress and pack vector `u` at `d_u = 11` bits into 1408 bytes (ciphertext `c1`).
    pub fn compress_d11(&self, out: &mut [u8; POLYVEC_COMP_D11_BYTES]) {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            unsafe { super::avx2::polyvec_compress_d11_avx2(self, out) };
            return;
        }
        for i in 0..K { poly_compress_d11(&self.0[i], chunk_mut::<POLY_COMP_D11_BYTES>(out, i)); }
    }

    /// Unpack and decompress 1408 bytes at `d_u = 11` bits into a `PolyVec`.
    pub fn decompress_d11(src: &[u8; POLYVEC_COMP_D11_BYTES]) -> Self {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            return unsafe { super::avx2::polyvec_decompress_d11_avx2(src) };
        }
        let mut v = Self::zero();
        for i in 0..K { v.0[i] = poly_decompress_d11(chunk_ref::<POLY_COMP_D11_BYTES>(src, i)); }
        v
    }

    /// Encode all 4 polynomials at 12 bits per coefficient into 1536 bytes.
    pub fn to_bytes_12(&self, out: &mut [u8; POLYVEC_BYTES]) {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            unsafe { super::avx2::polyvec_to_bytes_12_avx2(self, out) };
            return;
        }
        for i in 0..K { poly_to_bytes_12(&self.0[i], chunk_mut::<POLY_BYTES>(out, i)); }
    }

    /// Decode 1536 bytes at 12 bits per coefficient into a `PolyVec`.
    pub fn from_bytes_12(src: &[u8; POLYVEC_BYTES]) -> Self {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            return unsafe { super::avx2::polyvec_from_bytes_12_avx2(src) };
        }
        let mut v = Self::zero();
        for i in 0..K { v.0[i] = poly_from_bytes_12(chunk_ref::<POLY_BYTES>(src, i)); }
        v
    }

    /// Checked decode verifying every 12-bit coefficient is strictly `< q = 3329`.
    pub fn from_bytes_12_checked(src: &[u8; POLYVEC_BYTES]) -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        if crate::lowlevel::arch::cpu_features().avx2 {
            return unsafe { super::avx2::polyvec_from_bytes_12_checked_avx2(src) };
        }
        let mut v = Self::zero();
        for i in 0..K { v.0[i] = poly_from_bytes_12_checked(chunk_ref::<POLY_BYTES>(src, i))?; }
        Some(v)
    }
}
