//! Core 2-way in-lane 256-bit AVX2 BLAKE3 block compression primitives.
//!
//! Packs two independent 128-bit BLAKE3 block states into low and high YMM lanes
//! with zero transposes, zero stack spills, and `(r0 + m) + r1` latency hiding.

#![cfg(target_arch = "x86_64")]

use core::arch::x86_64::{
    __m128i, __m256i, _mm256_add_epi32, _mm256_alignr_epi8, _mm256_blend_epi16,
    _mm256_broadcastsi128_si256, _mm256_castps_si256, _mm256_castsi128_si256, _mm256_castsi256_ps,
    _mm256_castsi256_si128, _mm256_extracti128_si256, _mm256_inserti128_si256, _mm256_setr_epi8,
    _mm256_shuffle_epi32, _mm256_shuffle_epi8, _mm256_shuffle_ps, _mm256_slli_epi32,
    _mm256_srli_epi32, _mm256_unpackhi_epi32, _mm256_unpacklo_epi32, _mm256_xor_si256,
    _mm_loadu_si128, _mm_setr_epi32, _mm_storeu_si128,
};

use super::compress::IV;

macro_rules! shuf_ps_256 {
    ($a:expr, $b:expr, $imm:literal) => {
        _mm256_castps_si256(_mm256_shuffle_ps(_mm256_castsi256_ps($a), _mm256_castsi256_ps($b), $imm))
    };
}

macro_rules! g_half_256 {
    ($r0:expr, $r1:expr, $r2:expr, $r3:expr, $mx:expr, $my:expr, $rot16:expr, $rot8:expr) => {{
        $r0 = _mm256_add_epi32(_mm256_add_epi32($r0, $mx), $r1);
        $r3 = _mm256_shuffle_epi8(_mm256_xor_si256($r3, $r0), $rot16);
        $r2 = _mm256_add_epi32($r2, $r3);
        let t = _mm256_xor_si256($r1, $r2);
        $r1 = _mm256_xor_si256(_mm256_srli_epi32(t, 12), _mm256_slli_epi32(t, 20));
        $r0 = _mm256_add_epi32(_mm256_add_epi32($r0, $my), $r1);
        $r3 = _mm256_shuffle_epi8(_mm256_xor_si256($r3, $r0), $rot8);
        $r2 = _mm256_add_epi32($r2, $r3);
        let t = _mm256_xor_si256($r1, $r2);
        $r1 = _mm256_xor_si256(_mm256_srli_epi32(t, 7), _mm256_slli_epi32(t, 25));
    }};
}

macro_rules! permute_msg_256 {
    ($m0:expr, $m1:expr, $m2:expr, $m3:expr) => {{
        let t0 = _mm256_unpacklo_epi32($m0, $m1);
        let t1 = _mm256_unpackhi_epi32($m0, $m1);
        let t2 = _mm256_unpacklo_epi32($m2, $m3);
        let t3 = _mm256_unpackhi_epi32($m2, $m3);
        let n0 = _mm256_blend_epi16(t1, _mm256_shuffle_epi32(t3, 0x00), 0xC0);
        let n1 = _mm256_alignr_epi8(shuf_ps_256!(t0, t2, 0xF4), t1, 12);
        let n2 = shuf_ps_256!(shuf_ps_256!(t0, t3, 0xAA), shuf_ps_256!(t2, t0, 0xF5), 0x88);
        let n3 = _mm256_shuffle_epi32(shuf_ps_256!($m3, $m2, 0x4E), 0x93);
        $m0 = n0; $m1 = n1; $m2 = n2; $m3 = n3;
    }};
}

/// Combines two 128-bit lanes (`lo` = bits 0..127, `hi` = bits 128..255) into a YMM register.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn pair_m128(lo: __m128i, hi: __m128i) -> __m256i {
    _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1)
}

/// Loads two 64-byte BLAKE3 blocks (`p0` in lane 0, `p1` in lane 1) into 4 YMM vectors.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn load_pair_blocks(p0: *const u8, p1: *const u8) -> (__m256i, __m256i, __m256i, __m256i) {
    (
        pair_m128(_mm_loadu_si128(p0 as *const __m128i), _mm_loadu_si128(p1 as *const __m128i)),
        pair_m128(_mm_loadu_si128(p0.add(16) as *const __m128i), _mm_loadu_si128(p1.add(16) as *const __m128i)),
        pair_m128(_mm_loadu_si128(p0.add(32) as *const __m128i), _mm_loadu_si128(p1.add(32) as *const __m128i)),
        pair_m128(_mm_loadu_si128(p0.add(48) as *const __m128i), _mm_loadu_si128(p1.add(48) as *const __m128i)),
    )
}

/// Extracts two 8-word chaining values from low/high YMM lanes.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn store_pair_cvs(cv0: __m256i, cv1: __m256i) -> [[u32; 8]; 2] {
    let mut out = [[0u32; 8]; 2];
    _mm_storeu_si128(out[0].as_mut_ptr() as *mut __m128i, _mm256_castsi256_si128(cv0));
    _mm_storeu_si128(out[0].as_mut_ptr().add(4) as *mut __m128i, _mm256_castsi256_si128(cv1));
    _mm_storeu_si128(out[1].as_mut_ptr() as *mut __m128i, _mm256_extracti128_si256(cv0, 1));
    _mm_storeu_si128(out[1].as_mut_ptr().add(4) as *mut __m128i, _mm256_extracti128_si256(cv1, 1));
    out
}

/// Compresses two independent BLAKE3 blocks simultaneously in low/high 128-bit YMM lanes.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn compress_2x_ymm(
    cv0: __m256i, cv1: __m256i,
    mut m0: __m256i, mut m1: __m256i, mut m2: __m256i, mut m3: __m256i,
    mut r3: __m256i,
) -> (__m256i, __m256i) {
    let rot16 = _mm256_setr_epi8(
        2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13, 2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13,
    );
    let rot8 = _mm256_setr_epi8(
        1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12, 1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12,
    );
    let (mut r0, mut r1) = (cv0, cv1);
    let mut r2 = _mm256_broadcastsi128_si256(_mm_setr_epi32(
        IV[0] as i32, IV[1] as i32, IV[2] as i32, IV[3] as i32,
    ));
    let mut round = 0usize;
    while round < 7 {
        g_half_256!(r0, r1, r2, r3, shuf_ps_256!(m0, m1, 0x88), shuf_ps_256!(m0, m1, 0xDD), rot16, rot8);
        r1 = _mm256_shuffle_epi32(r1, 0x39);
        r2 = _mm256_shuffle_epi32(r2, 0x4E);
        r3 = _mm256_shuffle_epi32(r3, 0x93);
        g_half_256!(r0, r1, r2, r3, shuf_ps_256!(m2, m3, 0x88), shuf_ps_256!(m2, m3, 0xDD), rot16, rot8);
        r1 = _mm256_shuffle_epi32(r1, 0x93);
        r2 = _mm256_shuffle_epi32(r2, 0x4E);
        r3 = _mm256_shuffle_epi32(r3, 0x39);
        round += 1;
        if round < 7 { permute_msg_256!(m0, m1, m2, m3); }
    }
    (_mm256_xor_si256(r0, r2), _mm256_xor_si256(r1, r3))
}
