//! AVX2 16-lane `i16` Cooley-Tukey forward NTT (FIPS 203 Algorithm 9).
//!
//! Operates in standard FIPS 203 bit-reversed order across all 7 butterfly layers
//! (`len = 128, 64, 32, 16, 8, 4, 2`) and produces bit-identical `i16` coefficients
//! to the scalar `ntt` kernel.

use core::arch::x86_64::{
    __m256i, _mm256_add_epi16, _mm256_loadu_si256, _mm256_permute2x128_si256, _mm256_set1_epi16,
    _mm256_storeu_si256, _mm256_sub_epi16, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64,
    _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
};

use super::super::params::{BARRETT_V, N, Q, QINV, ZETAS};
use super::tables::{FWD_Z5, FWD_Z5_QINV, FWD_Z6, FWD_Z6_QINV, FWD_Z7, FWD_Z7_QINV};
use super::{barrett_vec, fqmul_precomp, load_tbl, shuf32_even_odd};

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn ct_bfly(
    a: __m256i,
    b: __m256i,
    z: __m256i,
    z_qinv: __m256i,
    v_q: __m256i,
) -> (__m256i, __m256i) {
    let t = fqmul_precomp(b, z, z_qinv, v_q);
    (_mm256_add_epi16(a, t), _mm256_sub_epi16(a, t))
}

/// Executes forward NTT layers 5 (`len = 8`), 6 (`len = 4`), 7 (`len = 2`), and Barrett
/// reduction in-register on consecutive 16-coeff vectors `(r0, r1)` for pair index `m in 0..8`.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn fwd_inner_pair(
    r0: __m256i,
    r1: __m256i,
    m: usize,
    v_q: __m256i,
    v_b: __m256i,
    v_512: __m256i,
) -> (__m256i, __m256i) {
    let lo = _mm256_permute2x128_si256(r0, r1, 0x20);
    let hi = _mm256_permute2x128_si256(r0, r1, 0x31);
    let (lo, hi) = ct_bfly(lo, hi, load_tbl(&FWD_Z5[m]), load_tbl(&FWD_Z5_QINV[m]), v_q);

    let a6 = _mm256_unpacklo_epi64(lo, hi);
    let b6 = _mm256_unpackhi_epi64(lo, hi);
    let (a6, b6) = ct_bfly(a6, b6, load_tbl(&FWD_Z6[m]), load_tbl(&FWD_Z6_QINV[m]), v_q);

    let (a7, b7) = shuf32_even_odd(a6, b6);
    let (a7, b7) = ct_bfly(a7, b7, load_tbl(&FWD_Z7[m]), load_tbl(&FWD_Z7_QINV[m]), v_q);
    let a7 = barrett_vec(a7, v_q, v_b, v_512);
    let b7 = barrett_vec(b7, v_q, v_b, v_512);

    let u0 = _mm256_unpacklo_epi32(a7, b7);
    let u1 = _mm256_unpackhi_epi32(a7, b7);
    let w0 = _mm256_unpacklo_epi64(u0, u1);
    let w1 = _mm256_unpackhi_epi64(u0, u1);
    (
        _mm256_permute2x128_si256(w0, w1, 0x20),
        _mm256_permute2x128_si256(w0, w1, 0x31),
    )
}

/// In-place AVX2 Cooley-Tukey forward NTT (FIPS 203 Algorithm 9).
#[target_feature(enable = "avx2")]
pub unsafe fn ntt_avx2(r: &mut [i16; N]) {
    let v_q = _mm256_set1_epi16(Q);
    let v_b = _mm256_set1_epi16(BARRETT_V as i16);
    let v_512 = _mm256_set1_epi16(512);
    let ptr = r.as_mut_ptr();

    // Pass 1: Layers 1 (len = 128) & 2 (len = 64) fused across 4 stride-4 groups.
    let z1 = _mm256_set1_epi16(ZETAS[1]);
    let z1q = _mm256_set1_epi16(ZETAS[1].wrapping_mul(QINV));
    let z2 = _mm256_set1_epi16(ZETAS[2]);
    let z2q = _mm256_set1_epi16(ZETAS[2].wrapping_mul(QINV));
    let z3 = _mm256_set1_epi16(ZETAS[3]);
    let z3q = _mm256_set1_epi16(ZETAS[3].wrapping_mul(QINV));

    for i in 0..4usize {
        let o = 16 * i;
        let v0 = _mm256_loadu_si256(ptr.add(o) as *const __m256i);
        let v1 = _mm256_loadu_si256(ptr.add(o + 64) as *const __m256i);
        let v2 = _mm256_loadu_si256(ptr.add(o + 128) as *const __m256i);
        let v3 = _mm256_loadu_si256(ptr.add(o + 192) as *const __m256i);

        let (v0, v2) = ct_bfly(v0, v2, z1, z1q, v_q);
        let (v1, v3) = ct_bfly(v1, v3, z1, z1q, v_q);
        let (v0, v1) = ct_bfly(v0, v1, z2, z2q, v_q);
        let (v2, v3) = ct_bfly(v2, v3, z3, z3q, v_q);

        _mm256_storeu_si256(ptr.add(o) as *mut __m256i, v0);
        _mm256_storeu_si256(ptr.add(o + 64) as *mut __m256i, v1);
        _mm256_storeu_si256(ptr.add(o + 128) as *mut __m256i, v2);
        _mm256_storeu_si256(ptr.add(o + 192) as *mut __m256i, v3);
    }

    // Pass 2: Layers 3..7 (len = 32, 16, 8, 4, 2) + Barrett fused per 64-coeff group.
    for g in 0..4usize {
        let base = 64 * g;
        let r0 = _mm256_loadu_si256(ptr.add(base) as *const __m256i);
        let r1 = _mm256_loadu_si256(ptr.add(base + 16) as *const __m256i);
        let r2 = _mm256_loadu_si256(ptr.add(base + 32) as *const __m256i);
        let r3 = _mm256_loadu_si256(ptr.add(base + 48) as *const __m256i);

        let z_l3 = _mm256_set1_epi16(ZETAS[4 + g]);
        let z_l3q = _mm256_set1_epi16(ZETAS[4 + g].wrapping_mul(QINV));
        let (r0, r2) = ct_bfly(r0, r2, z_l3, z_l3q, v_q);
        let (r1, r3) = ct_bfly(r1, r3, z_l3, z_l3q, v_q);

        let m0 = 2 * g;
        let z_l4a = _mm256_set1_epi16(ZETAS[8 + m0]);
        let z_l4aq = _mm256_set1_epi16(ZETAS[8 + m0].wrapping_mul(QINV));
        let (r0, r1) = ct_bfly(r0, r1, z_l4a, z_l4aq, v_q);
        let (r0, r1) = fwd_inner_pair(r0, r1, m0, v_q, v_b, v_512);

        let m1 = m0 + 1;
        let z_l4b = _mm256_set1_epi16(ZETAS[8 + m1]);
        let z_l4bq = _mm256_set1_epi16(ZETAS[8 + m1].wrapping_mul(QINV));
        let (r2, r3) = ct_bfly(r2, r3, z_l4b, z_l4bq, v_q);
        let (r2, r3) = fwd_inner_pair(r2, r3, m1, v_q, v_b, v_512);

        _mm256_storeu_si256(ptr.add(base) as *mut __m256i, r0);
        _mm256_storeu_si256(ptr.add(base + 16) as *mut __m256i, r1);
        _mm256_storeu_si256(ptr.add(base + 32) as *mut __m256i, r2);
        _mm256_storeu_si256(ptr.add(base + 48) as *mut __m256i, r3);
    }
}
