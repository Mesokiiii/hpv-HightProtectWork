//! AVX2 16-lane `d = 12` polynomial byte serialization and FIPS 203 Section 7.2
//! modulus-checked deserialization (`384` bytes <-> `256` coefficients).

use core::arch::x86_64::{
    __m128i, __m256i, _mm256_add_epi16, _mm256_and_si256, _mm256_blend_epi16, _mm256_castsi128_si256,
    _mm256_castsi256_si128, _mm256_cmpgt_epi16, _mm256_extracti128_si256, _mm256_inserti128_si256,
    _mm256_loadu_si256, _mm256_madd_epi16, _mm256_movemask_epi8, _mm256_or_si256, _mm256_set1_epi16,
    _mm256_set1_epi32, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_srai_epi16,
    _mm256_srli_epi16, _mm256_storeu_si256, _mm256_sub_epi16, _mm_extract_epi32, _mm_loadu_si128,
    _mm_srli_si128, _mm_storel_epi64, _mm_storeu_si128,
};

use super::super::params::{BARRETT_V, N, POLY_BYTES, Q};
use super::barrett_canon_vec;
use super::codec_tables::{load_u8x32, PACK12_SHUF, UNPACK12_SHUF};

/// Unpacks 24 bytes (12 in `lo12`, 12 in `hi12`) into 16 x 12-bit values in `[0, 4095]`.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn unpack_24_bytes_12(
    lo12: __m128i,
    hi12: __m128i,
    shuf: __m256i,
    mask_0fff: __m256i,
) -> __m256i {
    let raw = _mm256_inserti128_si256(_mm256_castsi128_si256(lo12), hi12, 1);
    let pairs = _mm256_shuffle_epi8(raw, shuf);
    let even = _mm256_and_si256(pairs, mask_0fff);
    let odd = _mm256_srli_epi16(pairs, 4);
    _mm256_blend_epi16(even, odd, 0xAA)
}

/// Safely loads 24 bytes for chunk `i in 0..16` of a 384-byte buffer into `(lo12, hi12)`.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn load_chunk24_384(src: *const u8, i: usize) -> (__m128i, __m128i) {
    let base = 24 * i;
    let lo = _mm_loadu_si128(src.add(base) as *const __m128i);
    let hi = if i < 15 {
        _mm_loadu_si128(src.add(base + 12) as *const __m128i)
    } else {
        // Last chunk reads bytes [368..384] and shifts right 4 -> bytes [372..384] in [0..12].
        _mm_srli_si128(_mm_loadu_si128(src.add(368) as *const __m128i), 4)
    };
    (lo, hi)
}

/// Canonical AVX2 `ByteEncode_12(p)`: reduces all 256 coeffs to `[0, q-1]` and packs 384 bytes.
/// Bit-identical to scalar `poly_to_bytes_12` for all `i16` inputs.
#[target_feature(enable = "avx2")]
pub unsafe fn poly_to_bytes_12_avx2(p: &[i16; N], out: &mut [u8; POLY_BYTES]) {
    let v_q = _mm256_set1_epi16(Q);
    let v_b = _mm256_set1_epi16(BARRETT_V as i16);
    let v_512 = _mm256_set1_epi16(512);
    let v_pack_mul = _mm256_set1_epi32(0x1000_0001u32 as i32);
    let pack_shuf = load_u8x32(&PACK12_SHUF);

    let src = p.as_ptr();
    let dst = out.as_mut_ptr();

    for i in 0..16usize {
        let v = _mm256_loadu_si256(src.add(16 * i) as *const __m256i);
        let canon = barrett_canon_vec(v, v_q, v_b, v_512);
        let dwords = _mm256_madd_epi16(canon, v_pack_mul);
        let packed = _mm256_shuffle_epi8(dwords, pack_shuf);
        let lo = _mm256_castsi256_si128(packed);
        let hi = _mm256_extracti128_si256(packed, 1);

        let base = 24 * i;
        _mm_storeu_si128(dst.add(base) as *mut __m128i, lo);
        if i < 15 {
            _mm_storeu_si128(dst.add(base + 12) as *mut __m128i, hi);
        } else {
            _mm_storel_epi64(dst.add(372) as *mut __m128i, hi);
            let tail4 = _mm_extract_epi32(hi, 2) as u32;
            core::ptr::write_unaligned(dst.add(380) as *mut u32, tail4.to_le());
        }
    }
}

/// AVX2 `ByteDecode_12(src)`: unpacks 384 bytes into 256 coefficients reduced into `[0, q-1]`.
/// Bit-identical to scalar `poly_from_bytes_12`.
#[allow(dead_code)]
#[target_feature(enable = "avx2")]
pub unsafe fn poly_from_bytes_12_avx2(src: &[u8; POLY_BYTES], out: &mut [i16; N]) {
    poly_from_bytes_12_avx2_ptr(src, out.as_mut_ptr());
}

/// Raw-pointer unchecked `ByteDecode_12` for writing into uninitialized `Poly` buffers.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn poly_from_bytes_12_avx2_ptr(src: &[u8; POLY_BYTES], dp: *mut i16) {
    let v_q = _mm256_set1_epi16(Q);
    let mask_0fff = _mm256_set1_epi16(0x0FFF);
    let shuf = load_u8x32(&UNPACK12_SHUF);
    let sp = src.as_ptr();

    for i in 0..16usize {
        let (lo, hi) = load_chunk24_384(sp, i);
        let vals = unpack_24_bytes_12(lo, hi, shuf, mask_0fff);
        // vals in [0, 4095] < 2*Q: single conditional subtract reduces into [0, Q-1].
        let sub = _mm256_sub_epi16(vals, v_q);
        let red = _mm256_add_epi16(sub, _mm256_and_si256(_mm256_srai_epi16(sub, 15), v_q));
        _mm256_storeu_si256(dp.add(16 * i) as *mut __m256i, red);
    }
}

/// FIPS 203 Section 7.2 checked AVX2 `ByteDecode_12`: returns `true` iff all 256 12-bit
/// values are strictly `< q = 3329`, writing them into `out`.
#[allow(dead_code)]
#[target_feature(enable = "avx2")]
pub unsafe fn poly_from_bytes_12_checked_avx2(src: &[u8; POLY_BYTES], out: &mut [i16; N]) -> bool {
    poly_from_bytes_12_checked_avx2_ptr(src, out.as_mut_ptr())
}

/// Raw-pointer checked `ByteDecode_12` for writing into uninitialized `Poly` buffers.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn poly_from_bytes_12_checked_avx2_ptr(
    src: &[u8; POLY_BYTES],
    dp: *mut i16,
) -> bool {
    let v_qm1 = _mm256_set1_epi16(Q - 1);
    let mask_0fff = _mm256_set1_epi16(0x0FFF);
    let shuf = load_u8x32(&UNPACK12_SHUF);
    let mut bad = _mm256_setzero_si256();
    let sp = src.as_ptr();

    for i in 0..16usize {
        let (lo, hi) = load_chunk24_384(sp, i);
        let vals = unpack_24_bytes_12(lo, hi, shuf, mask_0fff);
        bad = _mm256_or_si256(bad, _mm256_cmpgt_epi16(vals, v_qm1));
        _mm256_storeu_si256(dp.add(16 * i) as *mut __m256i, vals);
    }

    _mm256_movemask_epi8(bad) == 0
}
