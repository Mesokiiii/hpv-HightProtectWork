//! AVX2 16-lane `i16` coefficient-wise polynomial operations for ML-KEM-1024.

use core::arch::x86_64::{
    __m256i, _mm256_add_epi16, _mm256_loadu_si256, _mm256_set1_epi16, _mm256_storeu_si256,
    _mm256_sub_epi16,
};

use super::super::params::{BARRETT_V, MONT_SQ, N, Q, QINV};
use super::{barrett_vec, csubq_vec, fqmul_precomp};

/// In-place AVX2 polynomial addition `a += b` (16 `i16` coefficients per cycle).
#[target_feature(enable = "avx2")]
pub unsafe fn poly_add_avx2(a: &mut [i16; N], b: &[i16; N]) {
    let ap = a.as_mut_ptr();
    let bp = b.as_ptr();
    let mut i = 0usize;
    while i < N {
        let va0 = _mm256_loadu_si256(ap.add(i) as *const __m256i);
        let vb0 = _mm256_loadu_si256(bp.add(i) as *const __m256i);
        let va1 = _mm256_loadu_si256(ap.add(i + 16) as *const __m256i);
        let vb1 = _mm256_loadu_si256(bp.add(i + 16) as *const __m256i);
        _mm256_storeu_si256(ap.add(i) as *mut __m256i, _mm256_add_epi16(va0, vb0));
        _mm256_storeu_si256(ap.add(i + 16) as *mut __m256i, _mm256_add_epi16(va1, vb1));
        i += 32;
    }
}

/// In-place AVX2 polynomial subtraction `a -= b` (16 `i16` coefficients per cycle).
#[target_feature(enable = "avx2")]
pub unsafe fn poly_sub_avx2(a: &mut [i16; N], b: &[i16; N]) {
    let ap = a.as_mut_ptr();
    let bp = b.as_ptr();
    let mut i = 0usize;
    while i < N {
        let va0 = _mm256_loadu_si256(ap.add(i) as *const __m256i);
        let vb0 = _mm256_loadu_si256(bp.add(i) as *const __m256i);
        let va1 = _mm256_loadu_si256(ap.add(i + 16) as *const __m256i);
        let vb1 = _mm256_loadu_si256(bp.add(i + 16) as *const __m256i);
        _mm256_storeu_si256(ap.add(i) as *mut __m256i, _mm256_sub_epi16(va0, vb0));
        _mm256_storeu_si256(ap.add(i + 16) as *mut __m256i, _mm256_sub_epi16(va1, vb1));
        i += 32;
    }
}

/// In-place AVX2 centered Barrett reduction of all 256 coefficients into `[-1664, 1664]`.
#[target_feature(enable = "avx2")]
pub unsafe fn poly_barrett_reduce_avx2(a: &mut [i16; N]) {
    let v_q = _mm256_set1_epi16(Q);
    let v_barrett = _mm256_set1_epi16(BARRETT_V as i16);
    let v_512 = _mm256_set1_epi16(512);
    let ap = a.as_mut_ptr();
    let mut i = 0usize;
    while i < N {
        let v0 = _mm256_loadu_si256(ap.add(i) as *const __m256i);
        let v1 = _mm256_loadu_si256(ap.add(i + 16) as *const __m256i);
        let r0 = barrett_vec(v0, v_q, v_barrett, v_512);
        let r1 = barrett_vec(v1, v_q, v_barrett, v_512);
        _mm256_storeu_si256(ap.add(i) as *mut __m256i, r0);
        _mm256_storeu_si256(ap.add(i + 16) as *mut __m256i, r1);
        i += 32;
    }
}

/// In-place AVX2 branchless canonical reduction into `[0, q-1]`.
#[target_feature(enable = "avx2")]
pub unsafe fn poly_csubq_avx2(a: &mut [i16; N]) {
    let v_q = _mm256_set1_epi16(Q);
    let ap = a.as_mut_ptr();
    let mut i = 0usize;
    while i < N {
        let v0 = _mm256_loadu_si256(ap.add(i) as *const __m256i);
        let v1 = _mm256_loadu_si256(ap.add(i + 16) as *const __m256i);
        _mm256_storeu_si256(ap.add(i) as *mut __m256i, csubq_vec(v0, v_q));
        _mm256_storeu_si256(ap.add(i + 16) as *mut __m256i, csubq_vec(v1, v_q));
        i += 32;
    }
}

/// In-place AVX2 Montgomery conversion `a[i] = fqmul(a[i], MONT_SQ)`.
#[target_feature(enable = "avx2")]
pub unsafe fn poly_tomont_avx2(a: &mut [i16; N]) {
    let v_q = _mm256_set1_epi16(Q);
    let v_f = _mm256_set1_epi16(MONT_SQ);
    let v_fqinv = _mm256_set1_epi16(MONT_SQ.wrapping_mul(QINV));
    let ap = a.as_mut_ptr();
    let mut i = 0usize;
    while i < N {
        let v0 = _mm256_loadu_si256(ap.add(i) as *const __m256i);
        let v1 = _mm256_loadu_si256(ap.add(i + 16) as *const __m256i);
        let r0 = fqmul_precomp(v0, v_f, v_fqinv, v_q);
        let r1 = fqmul_precomp(v1, v_f, v_fqinv, v_q);
        _mm256_storeu_si256(ap.add(i) as *mut __m256i, r0);
        _mm256_storeu_si256(ap.add(i + 16) as *mut __m256i, r1);
        i += 32;
    }
}
