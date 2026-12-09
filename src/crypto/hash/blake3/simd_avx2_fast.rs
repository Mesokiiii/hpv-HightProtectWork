//! One-shot AVX2 BLAKE3 hash fast paths (`<= 2 KiB`, `8 KiB`, and `16 KiB`).
//!
//! Eliminates `Blake3Hasher` stack setup, `cv_stack` zeroization overhead, and
//! serial parent bottlenecks for packet-sized (`1408 B`) and bulk (`16 KiB`) digests.

#![cfg(target_arch = "x86_64")]

use core::arch::x86_64::{
    __m128i, _mm256_broadcastsi128_si256, _mm256_castsi256_si128, _mm256_extracti128_si256,
    _mm256_setr_epi32, _mm_loadu_si128, _mm_setr_epi32, _mm_storeu_si128,
};

use crate::lowlevel::memory::zeroize::Zeroize;

use super::compress::{BLOCK_LEN, CHUNK_END, CHUNK_LEN, CHUNK_START, IV, OUT_LEN, PARENT, ROOT};
use super::simd_avx2::compress_x8_avx2;
use super::simd_avx2_2x::{compress_2x_ymm, load_pair_blocks};
use super::simd_avx2_4x::{compress_x2_parents_avx2, merge_8_top_pair_avx2};
use super::simd_sse::compress_1x_xmm;

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn load_block_1x(p: *const u8) -> (__m128i, __m128i, __m128i, __m128i) {
    (
        _mm_loadu_si128(p as *const __m128i),
        _mm_loadu_si128(p.add(16) as *const __m128i),
        _mm_loadu_si128(p.add(32) as *const __m128i),
        _mm_loadu_si128(p.add(48) as *const __m128i),
    )
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn store_digest(o0: __m128i, o1: __m128i) -> [u8; OUT_LEN] {
    let mut out = [0u8; OUT_LEN];
    _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, o0);
    _mm_storeu_si128(out.as_mut_ptr().add(16) as *mut __m128i, o1);
    out
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn root_parent_avx2(left: &[u32; 8], right: &[u32; 8]) -> [u8; OUT_LEN] {
    let iv_lo = _mm_loadu_si128(IV.as_ptr() as *const __m128i);
    let iv_hi = _mm_loadu_si128(IV.as_ptr().add(4) as *const __m128i);
    let m0 = _mm_loadu_si128(left.as_ptr() as *const __m128i);
    let m1 = _mm_loadu_si128(left.as_ptr().add(4) as *const __m128i);
    let m2 = _mm_loadu_si128(right.as_ptr() as *const __m128i);
    let m3 = _mm_loadu_si128(right.as_ptr().add(4) as *const __m128i);
    let r3 = _mm_setr_epi32(0, 0, BLOCK_LEN as i32, (PARENT | ROOT) as i32);
    let (o0, o1) = compress_1x_xmm(iv_lo, iv_hi, m0, m1, m2, m3, r3);
    store_digest(o0, o1)
}

#[target_feature(enable = "avx2")]
unsafe fn oneshot_1_chunk_avx2(data: &[u8]) -> [u8; OUT_LEN] {
    let mut cv0 = _mm_loadu_si128(IV.as_ptr() as *const __m128i);
    let mut cv1 = _mm_loadu_si128(IV.as_ptr().add(4) as *const __m128i);
    let n = if data.is_empty() { 1 } else { (data.len() + 63) >> 6 };
    let base = data.as_ptr();
    for blk in 0..(n - 1) {
        let bf = if blk == 0 { CHUNK_START } else { 0 };
        let (m0, m1, m2, m3) = load_block_1x(base.add(blk * BLOCK_LEN));
        (cv0, cv1) = compress_1x_xmm(cv0, cv1, m0, m1, m2, m3, _mm_setr_epi32(0, 0, 64, bf as i32));
    }
    let (off, rem) = ((n - 1) * BLOCK_LEN, data.len() - (n - 1) * BLOCK_LEN);
    let bf = (if n == 1 { CHUNK_START } else { 0 }) | CHUNK_END | ROOT;
    let (m0, m1, m2, m3) = if rem == BLOCK_LEN {
        load_block_1x(base.add(off))
    } else {
        let mut pad = [0u8; BLOCK_LEN];
        pad[..rem].copy_from_slice(&data[off..]);
        let ms = load_block_1x(pad.as_ptr());
        pad.zeroize();
        ms
    };
    (cv0, cv1) = compress_1x_xmm(cv0, cv1, m0, m1, m2, m3, _mm_setr_epi32(0, 0, rem as i32, bf as i32));
    store_digest(cv0, cv1)
}

#[target_feature(enable = "avx2")]
unsafe fn oneshot_2_chunks_avx2(data: &[u8]) -> [u8; OUT_LEN] {
    let iv_lo = _mm_loadu_si128(IV.as_ptr() as *const __m128i);
    let iv_hi = _mm_loadu_si128(IV.as_ptr().add(4) as *const __m128i);
    let (mut cv0, mut cv1) = (_mm256_broadcastsi128_si256(iv_lo), _mm256_broadcastsi128_si256(iv_hi));
    let (p0, chunk1) = (data.as_ptr(), &data[CHUNK_LEN..]);
    let n1 = (chunk1.len() + 63) >> 6;
    for blk in 0..(n1 - 1) {
        let bf = if blk == 0 { CHUNK_START } else { 0 };
        let (m0, m1, m2, m3) = load_pair_blocks(p0.add(blk * BLOCK_LEN), chunk1.as_ptr().add(blk * BLOCK_LEN));
        let r3 = _mm256_setr_epi32(0, 0, 64, bf as i32, 1, 0, 64, bf as i32);
        (cv0, cv1) = compress_2x_ymm(cv0, cv1, m0, m1, m2, m3, r3);
    }
    let (last_blk, off) = (n1 - 1, (n1 - 1) * BLOCK_LEN);
    let rem = chunk1.len() - off;
    let f0 = (if last_blk == 0 { CHUNK_START } else { 0 }) | (if last_blk == 15 { CHUNK_END } else { 0 });
    let f1 = (if last_blk == 0 { CHUNK_START } else { 0 }) | CHUNK_END;
    let (m0, m1, m2, m3) = if rem == BLOCK_LEN {
        load_pair_blocks(p0.add(off), chunk1.as_ptr().add(off))
    } else {
        let mut pad = [0u8; BLOCK_LEN];
        pad[..rem].copy_from_slice(&chunk1[off..]);
        let ms = load_pair_blocks(p0.add(off), pad.as_ptr());
        pad.zeroize();
        ms
    };
    let r3 = _mm256_setr_epi32(0, 0, 64, f0 as i32, 1, 0, rem as i32, f1 as i32);
    (cv0, cv1) = compress_2x_ymm(cv0, cv1, m0, m1, m2, m3, r3);
    let (c1_lo, c1_hi) = (_mm256_extracti128_si256(cv0, 1), _mm256_extracti128_si256(cv1, 1));
    let (mut c0_lo, mut c0_hi) = (_mm256_castsi256_si128(cv0), _mm256_castsi256_si128(cv1));
    for blk in n1..16usize {
        let bf = if blk == 15 { CHUNK_END } else { 0 };
        let (m0, m1, m2, m3) = load_block_1x(p0.add(blk * BLOCK_LEN));
        (c0_lo, c0_hi) = compress_1x_xmm(c0_lo, c0_hi, m0, m1, m2, m3, _mm_setr_epi32(0, 0, 64, bf as i32));
    }
    let (o0, o1) = compress_1x_xmm(iv_lo, iv_hi, c0_lo, c0_hi, c1_lo, c1_hi, _mm_setr_epi32(0, 0, 64, (PARENT | ROOT) as i32));
    store_digest(o0, o1)
}

/// Fast one-shot AVX2 unkeyed BLAKE3 hash for `<= 2 KiB`, `8 KiB`, and `16 KiB` inputs.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn oneshot_hash_avx2(data: &[u8]) -> Option<[u8; OUT_LEN]> {
    let len = data.len();
    if len <= CHUNK_LEN { return Some(oneshot_1_chunk_avx2(data)); }
    if len <= 2 * CHUNK_LEN { return Some(oneshot_2_chunks_avx2(data)); }
    if len == 8 * CHUNK_LEN {
        let mut cvs = compress_x8_avx2(data.try_into().unwrap(), &IV, 0, 0);
        let [p03, p47] = merge_8_top_pair_avx2(&cvs, &IV, 0);
        cvs.zeroize();
        return Some(root_parent_avx2(&p03, &p47));
    }
    if len == 16 * CHUNK_LEN {
        let mut c0 = compress_x8_avx2(data[..8 * CHUNK_LEN].try_into().unwrap(), &IV, 0, 0);
        let [p03, p47] = merge_8_top_pair_avx2(&c0, &IV, 0);
        c0.zeroize();
        let mut c1 = compress_x8_avx2(data[8 * CHUNK_LEN..].try_into().unwrap(), &IV, 8, 0);
        let [p8b, pcf] = merge_8_top_pair_avx2(&c1, &IV, 0);
        c1.zeroize();
        let [s0, s1] = compress_x2_parents_avx2(&p03, &p47, &p8b, &pcf, &IV, 0);
        return Some(root_parent_avx2(&s0, &s1));
    }
    None
}
