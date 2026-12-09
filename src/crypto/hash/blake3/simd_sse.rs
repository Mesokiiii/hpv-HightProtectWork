//! Single-block 4-wide SIMD BLAKE3 compression (SSSE3/SSE4.1 and VEX-encoded AVX2).
//!
//! Keeps all 16 state words and all 16 message words resident in XMM registers,
//! using `pshufb` for 1-cycle `rotr16`/`rotr8`, reassociated `(r0 + m) + r1`
//! critical-path hiding, and an in-register 13-op message permutation across 7 rounds.

#![cfg(target_arch = "x86_64")]

use core::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_castps_si128, _mm_castsi128_ps,
    _mm_loadu_si128, _mm_setr_epi32, _mm_setr_epi8, _mm_shuffle_epi32, _mm_shuffle_epi8,
    _mm_shuffle_ps, _mm_slli_epi32, _mm_srli_epi32, _mm_storeu_si128, _mm_unpackhi_epi32,
    _mm_unpacklo_epi32, _mm_xor_si128,
};

use super::compress::IV;

macro_rules! shuf_ps {
    ($a:expr, $b:expr, $imm:literal) => {
        _mm_castps_si128(_mm_shuffle_ps(_mm_castsi128_ps($a), _mm_castsi128_ps($b), $imm))
    };
}

macro_rules! g_half_128 {
    ($r0:expr, $r1:expr, $r2:expr, $r3:expr, $mx:expr, $my:expr, $rot16:expr, $rot8:expr) => {{
        $r0 = _mm_add_epi32(_mm_add_epi32($r0, $mx), $r1);
        $r3 = _mm_shuffle_epi8(_mm_xor_si128($r3, $r0), $rot16);
        $r2 = _mm_add_epi32($r2, $r3);
        let t = _mm_xor_si128($r1, $r2);
        $r1 = _mm_xor_si128(_mm_srli_epi32(t, 12), _mm_slli_epi32(t, 20));
        $r0 = _mm_add_epi32(_mm_add_epi32($r0, $my), $r1);
        $r3 = _mm_shuffle_epi8(_mm_xor_si128($r3, $r0), $rot8);
        $r2 = _mm_add_epi32($r2, $r3);
        let t = _mm_xor_si128($r1, $r2);
        $r1 = _mm_xor_si128(_mm_srli_epi32(t, 7), _mm_slli_epi32(t, 25));
    }};
}

macro_rules! permute_msg_128 {
    ($m0:expr, $m1:expr, $m2:expr, $m3:expr) => {{
        let t0 = _mm_unpacklo_epi32($m0, $m1);
        let t1 = _mm_unpackhi_epi32($m0, $m1);
        let t2 = _mm_unpacklo_epi32($m2, $m3);
        let t3 = _mm_unpackhi_epi32($m2, $m3);
        let n0 = _mm_blend_epi16(t1, _mm_shuffle_epi32(t3, 0x00), 0xC0);
        let n1 = _mm_alignr_epi8(shuf_ps!(t0, t2, 0xF4), t1, 12);
        let n2 = shuf_ps!(shuf_ps!(t0, t3, 0xAA), shuf_ps!(t2, t0, 0xF5), 0x88);
        let n3 = _mm_shuffle_epi32(shuf_ps!($m3, $m2, 0x4E), 0x93);
        $m0 = n0; $m1 = n1; $m2 = n2; $m3 = n3;
    }};
}

macro_rules! rounds_128 {
    ($r0:expr, $r1:expr, $r2:expr, $r3:expr, $m0:expr, $m1:expr, $m2:expr, $m3:expr) => {{
        let rot16 = _mm_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
        let rot8 = _mm_setr_epi8(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);
        let mut round = 0usize;
        while round < 7 {
            let mx_c = shuf_ps!($m0, $m1, 0x88);
            let my_c = shuf_ps!($m0, $m1, 0xDD);
            g_half_128!($r0, $r1, $r2, $r3, mx_c, my_c, rot16, rot8);
            $r1 = _mm_shuffle_epi32($r1, 0x39);
            $r2 = _mm_shuffle_epi32($r2, 0x4E);
            $r3 = _mm_shuffle_epi32($r3, 0x93);
            let mx_d = shuf_ps!($m2, $m3, 0x88);
            let my_d = shuf_ps!($m2, $m3, 0xDD);
            g_half_128!($r0, $r1, $r2, $r3, mx_d, my_d, rot16, rot8);
            $r1 = _mm_shuffle_epi32($r1, 0x93);
            $r2 = _mm_shuffle_epi32($r2, 0x4E);
            $r3 = _mm_shuffle_epi32($r3, 0x39);
            round += 1;
            if round < 7 { permute_msg_128!($m0, $m1, $m2, $m3); }
        }
    }};
}

macro_rules! compress_128_body {
    ($cv:expr, $block_words:expr, $counter:expr, $block_len:expr, $flags:expr) => {{
        let cv0 = _mm_loadu_si128($cv.as_ptr() as *const __m128i);
        let cv1 = _mm_loadu_si128($cv.as_ptr().add(4) as *const __m128i);
        let (mut r0, mut r1) = (cv0, cv1);
        let mut r2 = _mm_setr_epi32(IV[0] as i32, IV[1] as i32, IV[2] as i32, IV[3] as i32);
        let mut r3 = _mm_setr_epi32(
            $counter as i32, ($counter >> 32) as i32, $block_len as i32, $flags as i32,
        );
        let bp = $block_words.as_ptr();
        let mut m0 = _mm_loadu_si128(bp as *const __m128i);
        let mut m1 = _mm_loadu_si128(bp.add(4) as *const __m128i);
        let mut m2 = _mm_loadu_si128(bp.add(8) as *const __m128i);
        let mut m3 = _mm_loadu_si128(bp.add(12) as *const __m128i);
        rounds_128!(r0, r1, r2, r3, m0, m1, m2, m3);
        let mut out = [0u32; 16];
        let op = out.as_mut_ptr();
        _mm_storeu_si128(op as *mut __m128i, _mm_xor_si128(r0, r2));
        _mm_storeu_si128(op.add(4) as *mut __m128i, _mm_xor_si128(r1, r3));
        _mm_storeu_si128(op.add(8) as *mut __m128i, _mm_xor_si128(r2, cv0));
        _mm_storeu_si128(op.add(12) as *mut __m128i, _mm_xor_si128(r3, cv1));
        out
    }};
}

/// In-register VEX 128-bit compression returning the truncated 8-word CV (`r0^r2, r1^r3`).
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn compress_1x_xmm(
    cv0: __m128i, cv1: __m128i,
    mut m0: __m128i, mut m1: __m128i, mut m2: __m128i, mut m3: __m128i,
    mut r3: __m128i,
) -> (__m128i, __m128i) {
    let (mut r0, mut r1) = (cv0, cv1);
    let mut r2 = _mm_setr_epi32(IV[0] as i32, IV[1] as i32, IV[2] as i32, IV[3] as i32);
    rounds_128!(r0, r1, r2, r3, m0, m1, m2, m3);
    (_mm_xor_si128(r0, r2), _mm_xor_si128(r1, r3))
}

/// Single-block BLAKE3 compression using SSSE3 + SSE4.1 intrinsics.
#[target_feature(enable = "ssse3,sse4.1")]
pub(crate) unsafe fn compress_sse41(
    cv: &[u32; 8], block_words: &[u32; 16], counter: u64, block_len: u32, flags: u32,
) -> [u32; 16] {
    compress_128_body!(cv, block_words, counter, block_len, flags)
}

/// VEX-encoded 128-bit single-block BLAKE3 compression for AVX2 CPUs (zero AVX-SSE penalty).
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn compress_avx2_1x(
    cv: &[u32; 8], block_words: &[u32; 16], counter: u64, block_len: u32, flags: u32,
) -> [u32; 16] {
    compress_128_body!(cv, block_words, counter, block_len, flags)
}
