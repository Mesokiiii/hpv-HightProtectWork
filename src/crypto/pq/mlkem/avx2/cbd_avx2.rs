//! Constant-time AVX2 16-lane `SamplePolyCBD_2` (FIPS 203 Algorithm 8, `eta = 2`).
//!
//! Processes 32 PRF input bytes (= 64 coefficients) per iteration across 4 iterations,
//! producing bit-identical `[-2, 2]` `i16` coefficients to scalar `sample_poly_cbd2`.

use core::arch::x86_64::{
    __m256i, _mm256_add_epi8, _mm256_and_si256, _mm256_castsi256_si128, _mm256_cvtepi8_epi16,
    _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_set1_epi8, _mm256_srli_epi16,
    _mm256_storeu_si256, _mm256_sub_epi8, _mm256_unpackhi_epi8, _mm256_unpacklo_epi8,
};

use super::super::params::{K, N};
use super::super::poly::Poly;
use super::super::polyvec::PolyVec;

/// Constant-time AVX2 `SamplePolyCBD_2`: maps 128 PRF bytes into 256 `i16` coeffs in `[-2, 2]`.
#[allow(dead_code)]
#[target_feature(enable = "avx2")]
pub unsafe fn sample_poly_cbd2_avx2(buf: &[u8; 128], out: &mut [i16; N]) {
    sample_poly_cbd2_avx2_ptr(buf, out.as_mut_ptr());
}

/// Samples all `K = 4` noise polynomials into an uninitialized `PolyVec` in one AVX2 pass.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn sample_cbd2_vec_avx2(prf_outs: &[[u8; 128]; K]) -> PolyVec {
    let mut v = core::mem::MaybeUninit::<PolyVec>::uninit();
    let base = core::ptr::addr_of_mut!((*v.as_mut_ptr()).0).cast::<Poly>();
    for i in 0..K {
        let dp = core::ptr::addr_of_mut!((*base.add(i)).0).cast::<i16>();
        sample_poly_cbd2_avx2_ptr(&prf_outs[i], dp);
    }
    v.assume_init()
}

/// Raw-pointer variant for writing directly into uninitialized `Poly` buffers (Miri-sound).
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn sample_poly_cbd2_avx2_ptr(buf: &[u8; 128], dst: *mut i16) {
    let mask_55 = _mm256_set1_epi8(0x55);
    let mask_03 = _mm256_set1_epi8(0x03);
    let src = buf.as_ptr();

    for i in 0..4usize {
        let d = _mm256_loadu_si256(src.add(32 * i) as *const __m256i);
        // 2-bit popcounts within each byte: four 2-bit sums [a_lo, b_lo, a_hi, b_hi].
        let t = _mm256_add_epi8(
            _mm256_and_si256(d, mask_55),
            _mm256_and_si256(_mm256_srli_epi16(d, 1), mask_55),
        );
        let c_even = _mm256_sub_epi8(
            _mm256_and_si256(t, mask_03),
            _mm256_and_si256(_mm256_srli_epi16(t, 2), mask_03),
        );
        let c_odd = _mm256_sub_epi8(
            _mm256_and_si256(_mm256_srli_epi16(t, 4), mask_03),
            _mm256_and_si256(_mm256_srli_epi16(t, 6), mask_03),
        );

        // Interleave into sequential signed i8s: u0 = [0..16 | 32..48], u1 = [16..32 | 48..64].
        let u0 = _mm256_unpacklo_epi8(c_even, c_odd);
        let u1 = _mm256_unpackhi_epi8(c_even, c_odd);

        let o = 64 * i;
        let v0 = _mm256_cvtepi8_epi16(_mm256_castsi256_si128(u0));
        let v1 = _mm256_cvtepi8_epi16(_mm256_castsi256_si128(u1));
        let v2 = _mm256_cvtepi8_epi16(_mm256_extracti128_si256(u0, 1));
        let v3 = _mm256_cvtepi8_epi16(_mm256_extracti128_si256(u1, 1));

        _mm256_storeu_si256(dst.add(o) as *mut __m256i, v0);
        _mm256_storeu_si256(dst.add(o + 16) as *mut __m256i, v1);
        _mm256_storeu_si256(dst.add(o + 32) as *mut __m256i, v2);
        _mm256_storeu_si256(dst.add(o + 48) as *mut __m256i, v3);
    }
}
