//! 2-way & 4-way AVX2 BLAKE3 multi-chunk compression and parallel subtree reducers.

#![cfg(target_arch = "x86_64")]

use core::arch::x86_64::{
    __m128i, _mm256_broadcastsi128_si256, _mm256_castsi256_si128, _mm256_extracti128_si256,
    _mm256_setr_epi32, _mm_loadu_si128, _mm_setr_epi32, _mm_storeu_si128,
};

use super::compress::{BLOCK_LEN, CHUNK_END, CHUNK_LEN, CHUNK_START, PARENT};
use super::simd_avx2_2x::{compress_2x_ymm, load_pair_blocks, pair_m128, store_pair_cvs};
use super::simd_sse::compress_1x_xmm;

/// Compresses two contiguous 1024-byte leaf chunks simultaneously via 2-way in-lane AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn compress_x2_full_avx2(
    chunks: &[u8; 2 * CHUNK_LEN], key_words: &[u32; 8], base_counter: u64, flags: u32,
) -> [[u32; 8]; 2] {
    let mut cv0 = _mm256_broadcastsi128_si256(_mm_loadu_si128(key_words.as_ptr() as *const __m128i));
    let mut cv1 = _mm256_broadcastsi128_si256(_mm_loadu_si128(key_words.as_ptr().add(4) as *const __m128i));
    let (p0, p1) = (chunks.as_ptr(), chunks.as_ptr().add(CHUNK_LEN));
    let (c0, c1) = (base_counter, base_counter.wrapping_add(1));
    for blk in 0..16usize {
        let bf = flags | if blk == 0 { CHUNK_START } else { 0 } | if blk == 15 { CHUNK_END } else { 0 };
        let (m0, m1, m2, m3) = load_pair_blocks(p0.add(blk * BLOCK_LEN), p1.add(blk * BLOCK_LEN));
        let r3 = _mm256_setr_epi32(
            c0 as i32, (c0 >> 32) as i32, BLOCK_LEN as i32, bf as i32,
            c1 as i32, (c1 >> 32) as i32, BLOCK_LEN as i32, bf as i32,
        );
        (cv0, cv1) = compress_2x_ymm(cv0, cv1, m0, m1, m2, m3, r3);
    }
    store_pair_cvs(cv0, cv1)
}

/// Compresses full `chunk0` (16 blocks) + `full_b1` (`0..=15`) streaming blocks of `chunk1`.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn compress_x2_partial_avx2(
    chunk0: &[u8; CHUNK_LEN], chunk1: &[u8], full_b1: usize,
    key_words: &[u32; 8], base_counter: u64, flags: u32,
) -> ([u32; 8], [u32; 8]) {
    debug_assert!(full_b1 <= 15 && chunk1.len() >= full_b1 * BLOCK_LEN);
    let mut cv0 = _mm256_broadcastsi128_si256(_mm_loadu_si128(key_words.as_ptr() as *const __m128i));
    let mut cv1 = _mm256_broadcastsi128_si256(_mm_loadu_si128(key_words.as_ptr().add(4) as *const __m128i));
    let (p0, p1) = (chunk0.as_ptr(), chunk1.as_ptr());
    let (c0, c1) = (base_counter, base_counter.wrapping_add(1));
    for blk in 0..full_b1 {
        let bf = flags | if blk == 0 { CHUNK_START } else { 0 };
        let (m0, m1, m2, m3) = load_pair_blocks(p0.add(blk * BLOCK_LEN), p1.add(blk * BLOCK_LEN));
        let r3 = _mm256_setr_epi32(
            c0 as i32, (c0 >> 32) as i32, BLOCK_LEN as i32, bf as i32,
            c1 as i32, (c1 >> 32) as i32, BLOCK_LEN as i32, bf as i32,
        );
        (cv0, cv1) = compress_2x_ymm(cv0, cv1, m0, m1, m2, m3, r3);
    }
    let mut cv1_out = [0u32; 8];
    _mm_storeu_si128(cv1_out.as_mut_ptr() as *mut __m128i, _mm256_extracti128_si256(cv0, 1));
    _mm_storeu_si128(cv1_out.as_mut_ptr().add(4) as *mut __m128i, _mm256_extracti128_si256(cv1, 1));
    let (mut c0_lo, mut c0_hi) = (_mm256_castsi256_si128(cv0), _mm256_castsi256_si128(cv1));
    for blk in full_b1..16usize {
        let bf = flags | if blk == 0 { CHUNK_START } else { 0 } | if blk == 15 { CHUNK_END } else { 0 };
        let bp = p0.add(blk * BLOCK_LEN);
        let r3 = _mm_setr_epi32(c0 as i32, (c0 >> 32) as i32, BLOCK_LEN as i32, bf as i32);
        (c0_lo, c0_hi) = compress_1x_xmm(
            c0_lo, c0_hi, _mm_loadu_si128(bp as *const __m128i),
            _mm_loadu_si128(bp.add(16) as *const __m128i),
            _mm_loadu_si128(bp.add(32) as *const __m128i),
            _mm_loadu_si128(bp.add(48) as *const __m128i), r3,
        );
    }
    let mut cv0_out = [0u32; 8];
    _mm_storeu_si128(cv0_out.as_mut_ptr() as *mut __m128i, c0_lo);
    _mm_storeu_si128(cv0_out.as_mut_ptr().add(4) as *mut __m128i, c0_hi);
    (cv0_out, cv1_out)
}

/// Compresses two independent Merkle parent nodes simultaneously via 2-way in-lane AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn compress_x2_parents_avx2(
    p0_l: &[u32; 8], p0_r: &[u32; 8], p1_l: &[u32; 8], p1_r: &[u32; 8],
    key_words: &[u32; 8], flags: u32,
) -> [[u32; 8]; 2] {
    let cv0 = _mm256_broadcastsi128_si256(_mm_loadu_si128(key_words.as_ptr() as *const __m128i));
    let cv1 = _mm256_broadcastsi128_si256(_mm_loadu_si128(key_words.as_ptr().add(4) as *const __m128i));
    let m0 = pair_m128(_mm_loadu_si128(p0_l.as_ptr() as *const __m128i), _mm_loadu_si128(p1_l.as_ptr() as *const __m128i));
    let m1 = pair_m128(_mm_loadu_si128(p0_l.as_ptr().add(4) as *const __m128i), _mm_loadu_si128(p1_l.as_ptr().add(4) as *const __m128i));
    let m2 = pair_m128(_mm_loadu_si128(p0_r.as_ptr() as *const __m128i), _mm_loadu_si128(p1_r.as_ptr() as *const __m128i));
    let m3 = pair_m128(_mm_loadu_si128(p0_r.as_ptr().add(4) as *const __m128i), _mm_loadu_si128(p1_r.as_ptr().add(4) as *const __m128i));
    let pf = (flags | PARENT) as i32;
    let r3 = _mm256_setr_epi32(0, 0, BLOCK_LEN as i32, pf, 0, 0, BLOCK_LEN as i32, pf);
    let (o0, o1) = compress_2x_ymm(cv0, cv1, m0, m1, m2, m3, r3);
    store_pair_cvs(o0, o1)
}

/// Reduces 8 leaf CVs into `[cv_0_3, cv_4_7]` in 3 parallel 2-way AVX2 parent calls.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn merge_8_top_pair_avx2(
    cvs: &[[u32; 8]; 8], key_words: &[u32; 8], flags: u32,
) -> [[u32; 8]; 2] {
    let [p01, p23] = compress_x2_parents_avx2(&cvs[0], &cvs[1], &cvs[2], &cvs[3], key_words, flags);
    let [p45, p67] = compress_x2_parents_avx2(&cvs[4], &cvs[5], &cvs[6], &cvs[7], key_words, flags);
    compress_x2_parents_avx2(&p01, &p23, &p45, &p67, key_words, flags)
}

/// Reduces an aligned 8-chunk subtree into its single non-root parent CV via AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn merge_8_cvs_avx2(
    cvs: &[[u32; 8]; 8], key_words: &[u32; 8], flags: u32,
) -> [u32; 8] {
    let [p03, p47] = merge_8_top_pair_avx2(cvs, key_words, flags);
    let k0 = _mm_loadu_si128(key_words.as_ptr() as *const __m128i);
    let k1 = _mm_loadu_si128(key_words.as_ptr().add(4) as *const __m128i);
    let m0 = _mm_loadu_si128(p03.as_ptr() as *const __m128i);
    let m1 = _mm_loadu_si128(p03.as_ptr().add(4) as *const __m128i);
    let m2 = _mm_loadu_si128(p47.as_ptr() as *const __m128i);
    let m3 = _mm_loadu_si128(p47.as_ptr().add(4) as *const __m128i);
    let r3 = _mm_setr_epi32(0, 0, BLOCK_LEN as i32, (flags | PARENT) as i32);
    let (o0, o1) = compress_1x_xmm(k0, k1, m0, m1, m2, m3, r3);
    let mut out = [0u32; 8];
    _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, o0);
    _mm_storeu_si128(out.as_mut_ptr().add(4) as *mut __m128i, o1);
    out
}
