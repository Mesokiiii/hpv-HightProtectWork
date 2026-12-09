//! AVX2 16-lane `d = 11` polynomial compression and decompression (`352` bytes per poly),
//! 100% bit-exact against FIPS 203 division via 16-lane residual correction and `vpmulhrsw`.

use core::arch::x86_64::{
    __m128i, __m256i, _mm256_add_epi16, _mm256_and_si256, _mm256_castsi128_si256,
    _mm256_castsi256_si128, _mm256_extracti128_si256, _mm256_inserti128_si256, _mm256_loadu_si256,
    _mm256_madd_epi16, _mm256_mulhi_epi16, _mm256_mulhi_epu16, _mm256_mulhrs_epi16,
    _mm256_mullo_epi16, _mm256_or_si256, _mm256_set1_epi16, _mm256_set1_epi32, _mm256_set1_epi64x,
    _mm256_shuffle_epi8, _mm256_slli_epi16, _mm256_slli_epi64, _mm256_srai_epi16,
    _mm256_srli_epi64, _mm256_storeu_si256, _mm256_sub_epi16, _mm_cvtsi128_si32, _mm_loadu_si128,
    _mm_srli_si128, _mm_storel_epi64, _mm_storeu_si128,
};

use super::super::params::{BARRETT_V, N, POLY_COMP_D11_BYTES, Q};
use super::codec_tables::{
    load_u8x32, PACK11_HI_SHUF, PACK11_LO_SHUF, UNPACK11_A_MASK, UNPACK11_A_MULT, UNPACK11_A_SHUF,
    UNPACK11_B_MASK, UNPACK11_B_MULT, UNPACK11_B_SHUF,
};
use super::{barrett_canon_vec, load_tbl};

/// Constant-time AVX2 `ByteEncode_11(Compress_11(p))`: pure 16-lane exact `Compress_11` + pack.
#[target_feature(enable = "avx2")]
pub unsafe fn poly_compress_d11_avx2(p: &[i16; N], out: &mut [u8; POLY_COMP_D11_BYTES]) {
    let v_q = _mm256_set1_epi16(Q);
    let v_b = _mm256_set1_epi16(BARRETT_V as i16);
    let v_512 = _mm256_set1_epi16(512);
    let v_8192 = _mm256_set1_epi16(8192);
    let v_1664 = _mm256_set1_epi16(1664);
    let v_2047 = _mm256_set1_epi16(2047);
    let m_1_2048 = _mm256_set1_epi32(0x0800_0001u32 as i32);
    let mask_lo32 = _mm256_set1_epi64x(0x0000_0000_FFFF_FFFFi64);
    let shuf_lo = load_u8x32(&PACK11_LO_SHUF);
    let shuf_hi = load_u8x32(&PACK11_HI_SHUF);

    let sp = p.as_ptr();
    let dp = out.as_mut_ptr();
    for i in 0..16usize {
        let v = _mm256_loadu_si256(sp.add(16 * i) as *const __m256i);
        let x = barrett_canon_vec(v, v_q, v_b, v_512);
        // Estimate y0 in {exact, exact + 1} via 16-bit reciprocal, then exact 16-bit residual fix.
        let t = _mm256_mulhi_epi16(_mm256_slli_epi16(x, 3), v_b);
        let y0 = _mm256_mulhrs_epi16(t, v_8192);
        let rem = _mm256_sub_epi16(
            _mm256_add_epi16(_mm256_slli_epi16(x, 11), v_1664),
            _mm256_mullo_epi16(y0, v_q),
        );
        let y = _mm256_and_si256(_mm256_add_epi16(y0, _mm256_srai_epi16(rem, 15)), v_2047);

        let d = _mm256_madd_epi16(y, m_1_2048);
        let q44 = _mm256_or_si256(
            _mm256_and_si256(d, mask_lo32),
            _mm256_slli_epi64(_mm256_srli_epi64(d, 32), 22),
        );
        let packed = _mm256_or_si256(
            _mm256_shuffle_epi8(q44, shuf_lo),
            _mm256_shuffle_epi8(_mm256_slli_epi64(q44, 4), shuf_hi),
        );
        let lo = _mm256_castsi256_si128(packed);
        let hi = _mm256_extracti128_si256(packed, 1);
        let base = 22 * i;
        _mm_storeu_si128(dp.add(base) as *mut __m128i, lo);
        if i < 15 {
            _mm_storeu_si128(dp.add(base + 11) as *mut __m128i, hi);
        } else {
            _mm_storel_epi64(dp.add(341) as *mut __m128i, hi);
            let tail4 = _mm_cvtsi128_si32(_mm_srli_si128(hi, 7)) as u32;
            core::ptr::write_unaligned(dp.add(348) as *mut u32, tail4.to_le());
        }
    }
}

/// Exact AVX2 `Decompress_11(ByteDecode_11(src))`: unpacks 22 bytes -> 16 coeffs via `vpmulhrsw`.
#[allow(dead_code)]
#[target_feature(enable = "avx2")]
pub unsafe fn poly_decompress_d11_avx2(src: &[u8; POLY_COMP_D11_BYTES], out: &mut [i16; N]) {
    poly_decompress_d11_avx2_ptr(src, out.as_mut_ptr());
}

/// Raw-pointer `Decompress_11` for writing directly into uninitialized `Poly` buffers (Miri-sound).
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn poly_decompress_d11_avx2_ptr(src: &[u8; POLY_COMP_D11_BYTES], dp: *mut i16) {
    let v_q = _mm256_set1_epi16(Q);
    let sa = load_u8x32(&UNPACK11_A_SHUF);
    let ma = load_tbl(&UNPACK11_A_MULT);
    let ka = load_tbl(&UNPACK11_A_MASK);
    let sb = load_u8x32(&UNPACK11_B_SHUF);
    let mb = load_tbl(&UNPACK11_B_MULT);
    let kb = load_tbl(&UNPACK11_B_MASK);
    let sp = src.as_ptr();

    for i in 0..16usize {
        let base = 22 * i;
        let lo = _mm_loadu_si128(sp.add(base) as *const __m128i);
        let hi = if i < 15 {
            _mm_loadu_si128(sp.add(base + 11) as *const __m128i)
        } else {
            _mm_srli_si128(_mm_loadu_si128(sp.add(336) as *const __m128i), 5)
        };
        let raw = _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1);
        let pa = _mm256_and_si256(_mm256_mullo_epi16(_mm256_shuffle_epi8(raw, sa), ma), ka);
        let pb = _mm256_and_si256(_mm256_mulhi_epu16(_mm256_shuffle_epi8(raw, sb), mb), kb);
        let res = _mm256_mulhrs_epi16(_mm256_or_si256(pa, pb), v_q);
        _mm256_storeu_si256(dp.add(16 * i) as *mut __m256i, res);
    }
}
