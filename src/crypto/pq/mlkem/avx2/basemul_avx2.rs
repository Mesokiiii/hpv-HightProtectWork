//! AVX2 16-lane `i16` degree-2 pointwise NTT multiplication (`poly_basemul_avx2`).
//!
//! Processes 16 degree-2 products (32 coefficients) per iteration with exact bit-for-bit
//! parity to scalar `poly_basemul_montgomery`.

use core::arch::x86_64::{
    __m256i, _mm256_add_epi16, _mm256_load_si256, _mm256_loadu_si256, _mm256_set1_epi16,
    _mm256_shuffle_epi8, _mm256_storeu_si256, _mm256_unpackhi_epi16, _mm256_unpackhi_epi64,
    _mm256_unpacklo_epi16, _mm256_unpacklo_epi64,
};

use super::super::params::{N, Q, QINV};
use super::tables::{BASEMUL_Z, BASEMUL_Z_QINV};
use super::{fqmul_precomp, fqmul_vec};

/// 32-byte-aligned `vpshufb` mask splitting each 128-bit lane `[x0,x1,x2,x3,x4,x5,x6,x7]`
/// into `[x0,x2,x4,x6 | x1,x3,x5,x7]` (even `i16`s in low qword, odd `i16`s in high qword).
#[repr(C, align(32))]
struct AlignMask([u8; 32]);

static DEINTERLEAVE_MASK: AlignMask = AlignMask([
    0, 1, 4, 5, 8, 9, 12, 13, 2, 3, 6, 7, 10, 11, 14, 15,
    0, 1, 4, 5, 8, 9, 12, 13, 2, 3, 6, 7, 10, 11, 14, 15,
]);

/// De-interleaves 32 consecutive `i16`s into `(even, odd)` 16-lane vectors matching `BASEMUL_Z`.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn load_deinterleave(ptr: *const i16, mask: __m256i) -> (__m256i, __m256i) {
    let v0 = _mm256_loadu_si256(ptr as *const __m256i);
    let v1 = _mm256_loadu_si256(ptr.add(16) as *const __m256i);
    let s0 = _mm256_shuffle_epi8(v0, mask);
    let s1 = _mm256_shuffle_epi8(v1, mask);
    (_mm256_unpacklo_epi64(s0, s1), _mm256_unpackhi_epi64(s0, s1))
}

/// Computes 16 parallel degree-2 products in `Z_q[X] / (X^2 - zeta)` returning `(r_even, r_odd)`.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn basemul_16(
    a_ev: __m256i,
    a_od: __m256i,
    b_ev: __m256i,
    b_od: __m256i,
    z: __m256i,
    zq: __m256i,
    v_q: __m256i,
    v_qinv: __m256i,
) -> (__m256i, __m256i) {
    let r0 = fqmul_vec(a_od, b_od, v_q, v_qinv);
    let r0 = fqmul_precomp(r0, z, zq, v_q);
    let r0 = _mm256_add_epi16(r0, fqmul_vec(a_ev, b_ev, v_q, v_qinv));
    let r1 = _mm256_add_epi16(
        fqmul_vec(a_ev, b_od, v_q, v_qinv),
        fqmul_vec(a_od, b_ev, v_q, v_qinv),
    );
    (r0, r1)
}

/// Pointwise AVX2 NTT multiplication `r = (a o b) * R^-1 (mod q)` (FIPS 203 Algorithm 11).
/// Bit-identical to scalar `poly_basemul_montgomery`.
#[target_feature(enable = "avx2")]
pub unsafe fn poly_basemul_avx2(r: &mut [i16; N], a: &[i16; N], b: &[i16; N]) {
    let v_q = _mm256_set1_epi16(Q);
    let v_qinv = _mm256_set1_epi16(QINV);
    let mask = _mm256_load_si256(DEINTERLEAVE_MASK.0.as_ptr() as *const __m256i);

    let rp = r.as_mut_ptr();
    let ap = a.as_ptr();
    let bp = b.as_ptr();

    for c in 0..8usize {
        let o = 32 * c;
        let (a_ev, a_od) = load_deinterleave(ap.add(o), mask);
        let (b_ev, b_od) = load_deinterleave(bp.add(o), mask);
        let z = _mm256_load_si256(BASEMUL_Z[c].0.as_ptr() as *const __m256i);
        let zq = _mm256_load_si256(BASEMUL_Z_QINV[c].0.as_ptr() as *const __m256i);

        let (r_ev, r_od) = basemul_16(a_ev, a_od, b_ev, b_od, z, zq, v_q, v_qinv);

        let out0 = _mm256_unpacklo_epi16(r_ev, r_od);
        let out1 = _mm256_unpackhi_epi16(r_ev, r_od);
        _mm256_storeu_si256(rp.add(o) as *mut __m256i, out0);
        _mm256_storeu_si256(rp.add(o + 16) as *mut __m256i, out1);
    }
}
