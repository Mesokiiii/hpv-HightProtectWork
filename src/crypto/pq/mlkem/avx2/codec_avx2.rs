//! AVX2 16-lane `d = 5` polynomial compression/decompression (`160` bytes per poly)
//! plus unified re-exports for `d = 11` and `d = 1` message AVX2 codecs.

use core::arch::x86_64::{
    __m128i, __m256i, _mm256_and_si256, _mm256_castsi128_si256, _mm256_castsi256_si128,
    _mm256_extracti128_si256, _mm256_inserti128_si256, _mm256_loadu_si256, _mm256_madd_epi16,
    _mm256_maddubs_epi16, _mm256_mulhi_epi16, _mm256_mulhrs_epi16, _mm256_mullo_epi16,
    _mm256_or_si256, _mm256_packus_epi16, _mm256_permute4x64_epi64, _mm256_set1_epi16,
    _mm256_set1_epi32, _mm256_set1_epi64x, _mm256_shuffle_epi8, _mm256_slli_epi64,
    _mm256_srli_epi64, _mm256_storeu_si256, _mm_extract_epi16, _mm_loadl_epi64, _mm_srli_si128,
    _mm_storel_epi64, _mm_storeu_si128,
};

use super::super::params::{BARRETT_V, N, POLY_COMP_D5_BYTES, Q};
pub use super::codec_d11_avx2::{poly_compress_d11_avx2, poly_decompress_d11_avx2};
use super::codec_tables::{load_u8x32, PACK5_SHUF, UNPACK5_MULT, UNPACK5_SHUF};
pub use super::msg_avx2::{poly_from_msg_avx2, poly_to_msg_avx2};
use super::{barrett_canon_vec, load_tbl};

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn compress5_16(
    v: __m256i,
    v_q: __m256i,
    v_b: __m256i,
    v_512: __m256i,
    v_1024: __m256i,
    v_31: __m256i,
) -> __m256i {
    let x = barrett_canon_vec(v, v_q, v_b, v_512);
    let t = _mm256_mulhi_epi16(x, v_b);
    _mm256_and_si256(_mm256_mulhrs_epi16(t, v_1024), v_31)
}

/// Constant-time AVX2 `ByteEncode_5(Compress_5(p))`: compresses 32 coeffs -> 20 bytes per iter.
#[target_feature(enable = "avx2")]
pub unsafe fn poly_compress_d5_avx2(p: &[i16; N], out: &mut [u8; POLY_COMP_D5_BYTES]) {
    let v_q = _mm256_set1_epi16(Q);
    let v_b = _mm256_set1_epi16(BARRETT_V as i16);
    let v_512 = _mm256_set1_epi16(512);
    let v_1024 = _mm256_set1_epi16(1024);
    let v_31 = _mm256_set1_epi16(31);
    let m_1_32 = _mm256_set1_epi16(0x2001);
    let m_1_1024 = _mm256_set1_epi32(0x0400_0001u32 as i32);
    let mask_lo32 = _mm256_set1_epi64x(0x0000_0000_FFFF_FFFFi64);
    let pack5 = load_u8x32(&PACK5_SHUF);

    let sp = p.as_ptr();
    let dp = out.as_mut_ptr();
    for i in 0..8usize {
        let v0 = _mm256_loadu_si256(sp.add(32 * i) as *const __m256i);
        let v1 = _mm256_loadu_si256(sp.add(32 * i + 16) as *const __m256i);
        let y0 = compress5_16(v0, v_q, v_b, v_512, v_1024, v_31);
        let y1 = compress5_16(v1, v_q, v_b, v_512, v_1024, v_31);
        let b = _mm256_permute4x64_epi64(_mm256_packus_epi16(y0, y1), 0xD8);
        let d = _mm256_madd_epi16(_mm256_maddubs_epi16(b, m_1_32), m_1_1024);
        let q40 = _mm256_or_si256(
            _mm256_and_si256(d, mask_lo32),
            _mm256_slli_epi64(_mm256_srli_epi64(d, 32), 20),
        );
        let packed = _mm256_shuffle_epi8(q40, pack5);
        let lo = _mm256_castsi256_si128(packed);
        let hi = _mm256_extracti128_si256(packed, 1);
        let base = 20 * i;
        _mm_storeu_si128(dp.add(base) as *mut __m128i, lo);
        if i < 7 {
            _mm_storeu_si128(dp.add(base + 10) as *mut __m128i, hi);
        } else {
            _mm_storel_epi64(dp.add(150) as *mut __m128i, hi);
            let tail2 = _mm_extract_epi16(hi, 4) as u16;
            core::ptr::write_unaligned(dp.add(158) as *mut u16, tail2.to_le());
        }
    }
}

/// Exact AVX2 `Decompress_5(ByteDecode_5(src))`: unpacks 10 bytes -> 16 coeffs via `vpmulhrsw`.
#[allow(dead_code)]
#[target_feature(enable = "avx2")]
pub unsafe fn poly_decompress_d5_avx2(src: &[u8; POLY_COMP_D5_BYTES], out: &mut [i16; N]) {
    poly_decompress_d5_avx2_ptr(src, out.as_mut_ptr());
}

/// Raw-pointer `Decompress_5` for writing directly into uninitialized `Poly` buffers (Miri-sound).
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn poly_decompress_d5_avx2_ptr(src: &[u8; POLY_COMP_D5_BYTES], dp: *mut i16) {
    let v_q = _mm256_set1_epi16(Q);
    let mask_7c00 = _mm256_set1_epi16(0x7C00);
    let shuf = load_u8x32(&UNPACK5_SHUF);
    let mult = load_tbl(&UNPACK5_MULT);
    let sp = src.as_ptr();

    for i in 0..16usize {
        let base = 10 * i;
        let lo = _mm_loadl_epi64(sp.add(base) as *const __m128i);
        let hi = if i < 15 {
            _mm_loadl_epi64(sp.add(base + 5) as *const __m128i)
        } else {
            _mm_srli_si128(_mm_loadl_epi64(sp.add(152) as *const __m128i), 3)
        };
        let raw = _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1);
        let shifted = _mm256_mullo_epi16(_mm256_shuffle_epi8(raw, shuf), mult);
        let res = _mm256_mulhrs_epi16(_mm256_and_si256(shifted, mask_7c00), v_q);
        _mm256_storeu_si256(dp.add(16 * i) as *mut __m256i, res);
    }
}
