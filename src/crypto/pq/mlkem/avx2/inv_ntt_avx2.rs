//! AVX2 16-lane `i16` Gentleman-Sande inverse NTT (FIPS 203 Algorithm 10).
//!
//! Provides exact bit-for-bit scalar parity (`inv_ntt_avx2`, `inv_ntt_tomont_avx2`) plus
//! lazy-Barrett `inv_ntt_tomont_lazy_avx2` for `[-1664, 1664]` inputs (eliminates 40 Barrett
//! reductions and 8 final Montgomery muls while remaining exact mod `q`).

use core::arch::x86_64::{
    __m256i, _mm256_add_epi16, _mm256_loadu_si256, _mm256_permute2x128_si256, _mm256_set1_epi16,
    _mm256_storeu_si256, _mm256_sub_epi16, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64,
    _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
};

use super::super::params::{
    fqmul, BARRETT_V, INV_NTT_SCALE, INV_NTT_TOMONT_SCALE, N, Q, QINV, ZETAS,
};
use super::tables::{INV_Z1, INV_Z1_QINV, INV_Z2, INV_Z2_QINV, INV_Z3, INV_Z3_QINV};
use super::{barrett_vec, fqmul_precomp, load_tbl, shuf32_even_odd};

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn gs_bfly<const SKIP_BARRETT: bool>(
    a: __m256i,
    b: __m256i,
    z: __m256i,
    z_qinv: __m256i,
    v_q: __m256i,
    v_b: __m256i,
    v_512: __m256i,
) -> (__m256i, __m256i) {
    let raw_sum = _mm256_add_epi16(a, b);
    let sum = if SKIP_BARRETT { raw_sum } else { barrett_vec(raw_sum, v_q, v_b, v_512) };
    let diff = fqmul_precomp(_mm256_sub_epi16(b, a), z, z_qinv, v_q);
    (sum, diff)
}

/// Executes inverse NTT layers 1..4 (`len = 2, 4, 8, 16`) in-register on pair `m in 0..8`.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn inv_inner_pair<const LAZY: bool>(
    r0: __m256i,
    r1: __m256i,
    m: usize,
    v_q: __m256i,
    v_b: __m256i,
    v_512: __m256i,
) -> (__m256i, __m256i) {
    let (a1, b1) = shuf32_even_odd(r0, r1);
    let (a1, b1) = gs_bfly::<LAZY>(a1, b1, load_tbl(&INV_Z1[m]), load_tbl(&INV_Z1_QINV[m]), v_q, v_b, v_512);
    let r0 = _mm256_unpacklo_epi32(a1, b1);
    let r1 = _mm256_unpackhi_epi32(a1, b1);

    let a2 = _mm256_unpacklo_epi64(r0, r1);
    let b2 = _mm256_unpackhi_epi64(r0, r1);
    let (a2, b2) = gs_bfly::<LAZY>(a2, b2, load_tbl(&INV_Z2[m]), load_tbl(&INV_Z2_QINV[m]), v_q, v_b, v_512);
    let r0 = _mm256_unpacklo_epi64(a2, b2);
    let r1 = _mm256_unpackhi_epi64(a2, b2);

    // Layer 3 (len = 8) always reduces sum so lazy intermediates stay <= 13312 (< i16::MAX).
    let a3 = _mm256_permute2x128_si256(r0, r1, 0x20);
    let b3 = _mm256_permute2x128_si256(r0, r1, 0x31);
    let (a3, b3) = gs_bfly::<false>(a3, b3, load_tbl(&INV_Z3[m]), load_tbl(&INV_Z3_QINV[m]), v_q, v_b, v_512);
    let r0 = _mm256_permute2x128_si256(a3, b3, 0x20);
    let r1 = _mm256_permute2x128_si256(a3, b3, 0x31);

    let z4 = _mm256_set1_epi16(ZETAS[15 - m]);
    let z4q = _mm256_set1_epi16(ZETAS[15 - m].wrapping_mul(QINV));
    gs_bfly::<LAZY>(r0, r1, z4, z4q, v_q, v_b, v_512)
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn inv_ntt_scaled_avx2<const LAZY: bool>(r: &mut [i16; N], scale: i16) {
    let v_q = _mm256_set1_epi16(Q);
    let v_b = _mm256_set1_epi16(BARRETT_V as i16);
    let v_512 = _mm256_set1_epi16(512);
    let ptr = r.as_mut_ptr();

    // Pass 1: Layers 1..5 (len = 2, 4, 8, 16, 32) fused per 64-coeff group.
    for g in 0..4usize {
        let base = 64 * g;
        let r0 = _mm256_loadu_si256(ptr.add(base) as *const __m256i);
        let r1 = _mm256_loadu_si256(ptr.add(base + 16) as *const __m256i);
        let r2 = _mm256_loadu_si256(ptr.add(base + 32) as *const __m256i);
        let r3 = _mm256_loadu_si256(ptr.add(base + 48) as *const __m256i);

        let (r0, r1) = inv_inner_pair::<LAZY>(r0, r1, 2 * g, v_q, v_b, v_512);
        let (r2, r3) = inv_inner_pair::<LAZY>(r2, r3, 2 * g + 1, v_q, v_b, v_512);

        let z5 = _mm256_set1_epi16(ZETAS[7 - g]);
        let z5q = _mm256_set1_epi16(ZETAS[7 - g].wrapping_mul(QINV));
        let (r0, r2) = gs_bfly::<LAZY>(r0, r2, z5, z5q, v_q, v_b, v_512);
        let (r1, r3) = gs_bfly::<LAZY>(r1, r3, z5, z5q, v_q, v_b, v_512);

        _mm256_storeu_si256(ptr.add(base) as *mut __m256i, r0);
        _mm256_storeu_si256(ptr.add(base + 16) as *mut __m256i, r1);
        _mm256_storeu_si256(ptr.add(base + 32) as *mut __m256i, r2);
        _mm256_storeu_si256(ptr.add(base + 48) as *mut __m256i, r3);
    }

    // Pass 2: Layers 6 (len = 64, always reduced), 7 (len = 128), and final scaling.
    let z3 = _mm256_set1_epi16(ZETAS[3]);
    let z3q = _mm256_set1_epi16(ZETAS[3].wrapping_mul(QINV));
    let z2 = _mm256_set1_epi16(ZETAS[2]);
    let z2q = _mm256_set1_epi16(ZETAS[2].wrapping_mul(QINV));
    let z1_eff = if LAZY { fqmul(ZETAS[1], scale) } else { ZETAS[1] };
    let z1 = _mm256_set1_epi16(z1_eff);
    let z1q = _mm256_set1_epi16(z1_eff.wrapping_mul(QINV));
    let v_s = _mm256_set1_epi16(scale);
    let v_sq = _mm256_set1_epi16(scale.wrapping_mul(QINV));

    for i in 0..4usize {
        let o = 16 * i;
        let v0 = _mm256_loadu_si256(ptr.add(o) as *const __m256i);
        let v1 = _mm256_loadu_si256(ptr.add(o + 64) as *const __m256i);
        let v2 = _mm256_loadu_si256(ptr.add(o + 128) as *const __m256i);
        let v3 = _mm256_loadu_si256(ptr.add(o + 192) as *const __m256i);

        let (v0, v1) = gs_bfly::<false>(v0, v1, z3, z3q, v_q, v_b, v_512);
        let (v2, v3) = gs_bfly::<false>(v2, v3, z2, z2q, v_q, v_b, v_512);
        let (v0, v2) = gs_bfly::<LAZY>(v0, v2, z1, z1q, v_q, v_b, v_512);
        let (v1, v3) = gs_bfly::<LAZY>(v1, v3, z1, z1q, v_q, v_b, v_512);

        let s2 = if LAZY { v2 } else { fqmul_precomp(v2, v_s, v_sq, v_q) };
        let s3 = if LAZY { v3 } else { fqmul_precomp(v3, v_s, v_sq, v_q) };
        _mm256_storeu_si256(ptr.add(o) as *mut __m256i, fqmul_precomp(v0, v_s, v_sq, v_q));
        _mm256_storeu_si256(ptr.add(o + 64) as *mut __m256i, fqmul_precomp(v1, v_s, v_sq, v_q));
        _mm256_storeu_si256(ptr.add(o + 128) as *mut __m256i, s2);
        _mm256_storeu_si256(ptr.add(o + 192) as *mut __m256i, s3);
    }
}

/// Exact mathematical AVX2 Gentleman-Sande inverse NTT (FIPS 203 Algorithm 10).
#[target_feature(enable = "avx2")]
pub unsafe fn inv_ntt_avx2(r: &mut [i16; N]) {
    inv_ntt_scaled_avx2::<false>(r, INV_NTT_SCALE);
}

/// Fused AVX2 inverse NTT multiplied by `R = 2^16 mod q` (exact `i16` parity to scalar).
#[target_feature(enable = "avx2")]
pub unsafe fn inv_ntt_tomont_avx2(r: &mut [i16; N]) {
    inv_ntt_scaled_avx2::<false>(r, INV_NTT_TOMONT_SCALE);
}

/// Lazy-Barrett AVX2 `inv_ntt_tomont` for `[-1664, 1664]` inputs (exact mod `q`, output in `[-1756, 1756]`).
#[target_feature(enable = "avx2")]
pub unsafe fn inv_ntt_tomont_lazy_avx2(r: &mut [i16; N]) {
    inv_ntt_scaled_avx2::<true>(r, INV_NTT_TOMONT_SCALE);
}
