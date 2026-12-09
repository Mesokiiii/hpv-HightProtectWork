//! AVX2 16-lane `d = 1` message encoding and decoding (`Decompress_1` / `Compress_1`).
//!
//! Bit-identical to scalar FIPS 203 `poly_from_msg` and `poly_to_msg` over all 65,536 `i16`
//! coefficient values, executing in strictly constant time with zero branches.

use core::arch::x86_64::{
    __m256i, _mm256_abs_epi16, _mm256_and_si256, _mm256_castsi256_si128, _mm256_cmpeq_epi16,
    _mm256_cmpgt_epi16, _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_set1_epi16,
    _mm256_storeu_si256, _mm_movemask_epi8, _mm_packs_epi16,
};

use super::super::params::{BARRETT_V, N, Q};
use super::codec_tables::MSG_BIT_MASKS;
use super::{barrett_vec, load_tbl};

/// Constant-time AVX2 `Decompress_1(ByteDecode_1(msg))`: maps each message bit to `0` or `1665`.
#[allow(dead_code)]
#[target_feature(enable = "avx2")]
pub unsafe fn poly_from_msg_avx2(msg: &[u8; 32], out: &mut [i16; N]) {
    poly_from_msg_avx2_ptr(msg, out.as_mut_ptr());
}

/// Raw-pointer variant for writing directly into uninitialized `Poly` buffers (Miri-sound).
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn poly_from_msg_avx2_ptr(msg: &[u8; 32], dp: *mut i16) {
    let v_half_q = _mm256_set1_epi16((Q + 1) / 2);
    let bit_masks = load_tbl(&MSG_BIT_MASKS);

    for i in 0..16usize {
        let bits = u16::from_le_bytes([msg[2 * i], msg[2 * i + 1]]) as i16;
        let v = _mm256_set1_epi16(bits);
        let eq = _mm256_cmpeq_epi16(_mm256_and_si256(v, bit_masks), bit_masks);
        let res = _mm256_and_si256(eq, v_half_q);
        _mm256_storeu_si256(dp.add(16 * i) as *mut __m256i, res);
    }
}

/// Constant-time AVX2 `ByteEncode_1(Compress_1(p))` recovering a 32-byte message.
///
/// Uses centered Barrett reduction into `[-1664, 1664]`: `Compress_1(r mod q) == 1` iff `|r| > 832`
/// (verified exact across all 65,536 `i16` inputs).
#[target_feature(enable = "avx2")]
pub unsafe fn poly_to_msg_avx2(p: &[i16; N]) -> [u8; 32] {
    let v_q = _mm256_set1_epi16(Q);
    let v_b = _mm256_set1_epi16(BARRETT_V as i16);
    let v_512 = _mm256_set1_epi16(512);
    let v_832 = _mm256_set1_epi16(832);
    let sp = p.as_ptr();
    let mut msg = [0u8; 32];

    for i in 0..16usize {
        let v = _mm256_loadu_si256(sp.add(16 * i) as *const __m256i);
        let r = barrett_vec(v, v_q, v_b, v_512);
        let gt = _mm256_cmpgt_epi16(_mm256_abs_epi16(r), v_832);
        let m16 = _mm_movemask_epi8(_mm_packs_epi16(
            _mm256_castsi256_si128(gt),
            _mm256_extracti128_si256(gt, 1),
        )) as u16;
        msg[2 * i] = (m16 & 0xFF) as u8;
        msg[2 * i + 1] = (m16 >> 8) as u8;
    }
    msg
}
