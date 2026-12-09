//! Number Theoretic Transform (FIPS 203 Algorithms 9–12) with runtime AVX2 dispatch.

use super::params::{
    barrett_reduce, fqmul, INV_NTT_SCALE, INV_NTT_TOMONT_SCALE, N, ZETAS,
};

/// Portable scalar Cooley-Tukey forward NTT (FIPS 203 Algorithm 9).
pub(crate) fn ntt_scalar(r: &mut [i16; N]) {
    let mut k = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[k];
            k += 1;
            let mut j = start;
            let end = start + len;
            while j < end {
                let t = fqmul(zeta, r[j + len]);
                r[j + len] = r[j] - t;
                r[j] += t;
                j += 1;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    for coeff in r.iter_mut() {
        *coeff = barrett_reduce(*coeff);
    }
}

/// In-place Cooley-Tukey forward NTT (FIPS 203 Algorithm 9).
/// Dispatches to AVX2 16-lane SIMD when available, with bit-exact portable fallback.
#[inline]
pub fn ntt(r: &mut [i16; N]) {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        unsafe { super::avx2::ntt_avx2(r) };
        return;
    }
    ntt_scalar(r);
}

/// Portable scalar Gentleman-Sande inverse NTT with caller-selected final Montgomery scale.
#[inline]
pub(crate) fn inv_ntt_scaled_scalar(r: &mut [i16; N], scale: i16) {
    let mut k = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[k];
            k -= 1;
            let mut j = start;
            let end = start + len;
            while j < end {
                let t = r[j];
                r[j] = barrett_reduce(t + r[j + len]);
                r[j + len] = fqmul(zeta, r[j + len] - t);
                j += 1;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in r.iter_mut() {
        *coeff = fqmul(*coeff, scale);
    }
}

/// Exact mathematical Gentleman-Sande inverse NTT (FIPS 203 Algorithm 10).
/// Satisfies `inv_ntt(ntt(f)) == f (mod q)` with no residual Montgomery factor.
#[inline]
pub fn inv_ntt(r: &mut [i16; N]) {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        unsafe { super::avx2::inv_ntt_avx2(r) };
        return;
    }
    inv_ntt_scaled_scalar(r, INV_NTT_SCALE);
}

/// Fused Gentleman-Sande inverse NTT multiplied by `R = 2^16 mod q`.
/// Cancels the `R^-1` factor produced by `basemul` / `pointwise_acc_montgomery`.
#[inline]
pub fn inv_ntt_tomont(r: &mut [i16; N]) {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        unsafe { super::avx2::inv_ntt_tomont_avx2(r) };
        return;
    }
    inv_ntt_scaled_scalar(r, INV_NTT_TOMONT_SCALE);
}

/// Degree-2 polynomial multiplication in `Z_q[X] / (X^2 - zeta)` (FIPS 203 Algorithm 12).
/// Input `zeta` is in Montgomery form; output carries factor `R^-1 (mod q)`.
#[inline(always)]
pub fn basemul(r: &mut [i16; 2], a: &[i16; 2], b: &[i16; 2], zeta: i16) {
    let mut r0 = fqmul(a[1], b[1]);
    r0 = fqmul(r0, zeta);
    r0 += fqmul(a[0], b[0]);
    let r1 = fqmul(a[0], b[1]) + fqmul(a[1], b[0]);
    r[0] = r0;
    r[1] = r1;
}

/// Portable scalar pointwise NTT multiplication `r = (a o b) * R^-1 (mod q)`.
pub(crate) fn poly_basemul_scalar(r: &mut [i16; N], a: &[i16; N], b: &[i16; N]) {
    for i in 0..64 {
        let base = 4 * i;
        let zeta = ZETAS[64 + i];
        let mut p0 = [0i16; 2];
        let mut p1 = [0i16; 2];
        basemul(&mut p0, &[a[base], a[base + 1]], &[b[base], b[base + 1]], zeta);
        basemul(&mut p1, &[a[base + 2], a[base + 3]], &[b[base + 2], b[base + 3]], -zeta);
        r[base] = p0[0];
        r[base + 1] = p0[1];
        r[base + 2] = p1[0];
        r[base + 3] = p1[1];
    }
}

/// Pointwise NTT multiplication `r = (a o b) * R^-1 (mod q)` (FIPS 203 Algorithm 11).
/// Dispatches to AVX2 16-lane SIMD when available, with bit-exact portable fallback.
#[inline]
pub fn poly_basemul_montgomery(r: &mut [i16; N], a: &[i16; N], b: &[i16; N]) {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        unsafe { super::avx2::poly_basemul_avx2(r, a, b) };
        return;
    }
    poly_basemul_scalar(r, a, b);
}
