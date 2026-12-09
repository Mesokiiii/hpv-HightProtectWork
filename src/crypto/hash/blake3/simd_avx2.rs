//! 5-to-8-way parallel AVX2 multi-chunk BLAKE3 compression (up to 8 x 1024 B chunks).
//!
//! Unrolls all 7 rounds with compile-time message offsets so `vpaddd` folds stack
//! operands directly, interleaves all 4 columns/diagonals for 3-port AVX2 saturation,
//! and reassociates `(v[a] + m) + v[b]` to hide memory latency behind shifts.

#![cfg(target_arch = "x86_64")]

use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_loadu_si256, _mm256_permute2x128_si256, _mm256_set1_epi32,
    _mm256_setr_epi32, _mm256_setr_epi8, _mm256_shuffle_epi8, _mm256_slli_epi32,
    _mm256_srli_epi32, _mm256_storeu_si256, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64,
    _mm256_unpacklo_epi32, _mm256_unpacklo_epi64, _mm256_xor_si256,
};

use super::compress::{BLOCK_LEN, CHUNK_END, CHUNK_LEN, CHUNK_START, IV};

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn transpose_8x8(r: [__m256i; 8]) -> [__m256i; 8] {
    let (t0, t1) = (_mm256_unpacklo_epi32(r[0], r[1]), _mm256_unpackhi_epi32(r[0], r[1]));
    let (t2, t3) = (_mm256_unpacklo_epi32(r[2], r[3]), _mm256_unpackhi_epi32(r[2], r[3]));
    let (t4, t5) = (_mm256_unpacklo_epi32(r[4], r[5]), _mm256_unpackhi_epi32(r[4], r[5]));
    let (t6, t7) = (_mm256_unpacklo_epi32(r[6], r[7]), _mm256_unpackhi_epi32(r[6], r[7]));
    let (u0, u1) = (_mm256_unpacklo_epi64(t0, t2), _mm256_unpackhi_epi64(t0, t2));
    let (u2, u3) = (_mm256_unpacklo_epi64(t1, t3), _mm256_unpackhi_epi64(t1, t3));
    let (u4, u5) = (_mm256_unpacklo_epi64(t4, t6), _mm256_unpackhi_epi64(t4, t6));
    let (u6, u7) = (_mm256_unpacklo_epi64(t5, t7), _mm256_unpackhi_epi64(t5, t7));
    [
        _mm256_permute2x128_si256(u0, u4, 0x20), _mm256_permute2x128_si256(u1, u5, 0x20),
        _mm256_permute2x128_si256(u2, u6, 0x20), _mm256_permute2x128_si256(u3, u7, 0x20),
        _mm256_permute2x128_si256(u0, u4, 0x31), _mm256_permute2x128_si256(u1, u5, 0x31),
        _mm256_permute2x128_si256(u2, u6, 0x31), _mm256_permute2x128_si256(u3, u7, 0x31),
    ]
}

macro_rules! g4_half_x8 {
    (
        $v:expr, ($a0:literal,$a1:literal,$a2:literal,$a3:literal),
        ($b0:literal,$b1:literal,$b2:literal,$b3:literal),
        ($c0:literal,$c1:literal,$c2:literal,$c3:literal),
        ($d0:literal,$d1:literal,$d2:literal,$d3:literal),
        ($m0:expr,$m1:expr,$m2:expr,$m3:expr), $shuf:expr, $sr:literal, $sl:literal
    ) => {{
        $v[$a0] = _mm256_add_epi32(_mm256_add_epi32($v[$a0], $m0), $v[$b0]); $v[$a1] = _mm256_add_epi32(_mm256_add_epi32($v[$a1], $m1), $v[$b1]);
        $v[$a2] = _mm256_add_epi32(_mm256_add_epi32($v[$a2], $m2), $v[$b2]); $v[$a3] = _mm256_add_epi32(_mm256_add_epi32($v[$a3], $m3), $v[$b3]);
        $v[$d0] = _mm256_shuffle_epi8(_mm256_xor_si256($v[$d0], $v[$a0]), $shuf); $v[$d1] = _mm256_shuffle_epi8(_mm256_xor_si256($v[$d1], $v[$a1]), $shuf);
        $v[$d2] = _mm256_shuffle_epi8(_mm256_xor_si256($v[$d2], $v[$a2]), $shuf); $v[$d3] = _mm256_shuffle_epi8(_mm256_xor_si256($v[$d3], $v[$a3]), $shuf);
        $v[$c0] = _mm256_add_epi32($v[$c0], $v[$d0]); $v[$c1] = _mm256_add_epi32($v[$c1], $v[$d1]);
        $v[$c2] = _mm256_add_epi32($v[$c2], $v[$d2]); $v[$c3] = _mm256_add_epi32($v[$c3], $v[$d3]);
        let mut t = _mm256_xor_si256($v[$b0], $v[$c0]); $v[$b0] = _mm256_xor_si256(_mm256_srli_epi32(t, $sr), _mm256_slli_epi32(t, $sl));
        t = _mm256_xor_si256($v[$b1], $v[$c1]); $v[$b1] = _mm256_xor_si256(_mm256_srli_epi32(t, $sr), _mm256_slli_epi32(t, $sl));
        t = _mm256_xor_si256($v[$b2], $v[$c2]); $v[$b2] = _mm256_xor_si256(_mm256_srli_epi32(t, $sr), _mm256_slli_epi32(t, $sl));
        t = _mm256_xor_si256($v[$b3], $v[$c3]); $v[$b3] = _mm256_xor_si256(_mm256_srli_epi32(t, $sr), _mm256_slli_epi32(t, $sl));
    }};
}

macro_rules! round_x8 {
    ($v:expr, $m:expr, $r16:expr, $r8:expr,
     $s0:literal,$s1:literal,$s2:literal,$s3:literal,$s4:literal,$s5:literal,$s6:literal,$s7:literal,
     $s8:literal,$s9:literal,$s10:literal,$s11:literal,$s12:literal,$s13:literal,$s14:literal,$s15:literal) => {{
        g4_half_x8!($v, (0,1,2,3), (4,5,6,7), (8,9,10,11), (12,13,14,15), ($m[$s0],$m[$s2],$m[$s4],$m[$s6]), $r16, 12, 20);
        g4_half_x8!($v, (0,1,2,3), (4,5,6,7), (8,9,10,11), (12,13,14,15), ($m[$s1],$m[$s3],$m[$s5],$m[$s7]), $r8, 7, 25);
        g4_half_x8!($v, (0,1,2,3), (5,6,7,4), (10,11,8,9), (15,12,13,14), ($m[$s8],$m[$s10],$m[$s12],$m[$s14]), $r16, 12, 20);
        g4_half_x8!($v, (0,1,2,3), (5,6,7,4), (10,11,8,9), (15,12,13,14), ($m[$s9],$m[$s11],$m[$s13],$m[$s15]), $r8, 7, 25);
    }};
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn load_transposed_half(ptrs: &[*const u8; 8], off: usize) -> [__m256i; 8] {
    transpose_8x8([
        _mm256_loadu_si256(ptrs[0].add(off) as *const __m256i), _mm256_loadu_si256(ptrs[1].add(off) as *const __m256i),
        _mm256_loadu_si256(ptrs[2].add(off) as *const __m256i), _mm256_loadu_si256(ptrs[3].add(off) as *const __m256i),
        _mm256_loadu_si256(ptrs[4].add(off) as *const __m256i), _mm256_loadu_si256(ptrs[5].add(off) as *const __m256i),
        _mm256_loadu_si256(ptrs[6].add(off) as *const __m256i), _mm256_loadu_si256(ptrs[7].add(off) as *const __m256i),
    ])
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn compress_x8_ptrs(
    ptrs: [*const u8; 8], key_words: &[u32; 8], base_counter: u64, flags: u32,
) -> [[u32; 8]; 8] {
    let rot16 = _mm256_setr_epi8(
        2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13, 2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13,
    );
    let rot8 = _mm256_setr_epi8(
        1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12, 1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12,
    );
    let mut cv = [_mm256_set1_epi32(0); 8];
    for i in 0..8 { cv[i] = _mm256_set1_epi32(key_words[i] as i32); }
    let (iv0, iv1) = (_mm256_set1_epi32(IV[0] as i32), _mm256_set1_epi32(IV[1] as i32));
    let (iv2, iv3) = (_mm256_set1_epi32(IV[2] as i32), _mm256_set1_epi32(IV[3] as i32));
    let c = |k: u64| base_counter.wrapping_add(k);
    let ctr_lo = _mm256_setr_epi32(
        c(0) as i32, c(1) as i32, c(2) as i32, c(3) as i32, c(4) as i32, c(5) as i32, c(6) as i32, c(7) as i32,
    );
    let ctr_hi = _mm256_setr_epi32(
        (c(0)>>32) as i32, (c(1)>>32) as i32, (c(2)>>32) as i32, (c(3)>>32) as i32,
        (c(4)>>32) as i32, (c(5)>>32) as i32, (c(6)>>32) as i32, (c(7)>>32) as i32,
    );
    let blen_v = _mm256_set1_epi32(BLOCK_LEN as i32);
    for blk in 0..16usize {
        let lo = load_transposed_half(&ptrs, blk * BLOCK_LEN);
        let hi = load_transposed_half(&ptrs, blk * BLOCK_LEN + 32);
        let m = [lo[0],lo[1],lo[2],lo[3],lo[4],lo[5],lo[6],lo[7], hi[0],hi[1],hi[2],hi[3],hi[4],hi[5],hi[6],hi[7]];
        let bf = flags | if blk == 0 { CHUNK_START } else { 0 } | if blk == 15 { CHUNK_END } else { 0 };
        let mut v = [cv[0],cv[1],cv[2],cv[3],cv[4],cv[5],cv[6],cv[7], iv0,iv1,iv2,iv3, ctr_lo,ctr_hi,blen_v,_mm256_set1_epi32(bf as i32)];
        round_x8!(v, m, rot16, rot8,  0, 1, 2, 3, 4, 5, 6, 7,  8, 9,10,11,12,13,14,15);
        round_x8!(v, m, rot16, rot8,  2, 6, 3,10, 7, 0, 4,13,  1,11,12, 5, 9,14,15, 8);
        round_x8!(v, m, rot16, rot8,  3, 4,10,12,13, 2, 7,14,  6, 5, 9, 0,11,15, 8, 1);
        round_x8!(v, m, rot16, rot8, 10, 7,12, 9,14, 3,13,15,  4, 0,11, 2, 5, 8, 1, 6);
        round_x8!(v, m, rot16, rot8, 12,13, 9,11,15,10,14, 8,  7, 2, 5, 3, 0, 1, 6, 4);
        round_x8!(v, m, rot16, rot8,  9,14,11, 5, 8,12,15, 1, 13, 3, 0,10, 2, 6, 4, 7);
        round_x8!(v, m, rot16, rot8, 11,15, 5, 0, 1, 9, 8, 6, 14,10, 2,12, 3, 4, 7,13);
        for i in 0..8 { cv[i] = _mm256_xor_si256(v[i], v[i + 8]); }
    }
    let out_vecs = transpose_8x8(cv);
    let mut out = [[0u32; 8]; 8];
    for k in 0..8 { _mm256_storeu_si256(out[k].as_mut_ptr() as *mut __m256i, out_vecs[k]); }
    out
}

/// Compresses eight contiguous 1024-byte BLAKE3 leaf chunks simultaneously via AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn compress_x8_avx2(
    chunks: &[u8; 8 * CHUNK_LEN], key_words: &[u32; 8], base_counter: u64, flags: u32,
) -> [[u32; 8]; 8] {
    let b = chunks.as_ptr();
    compress_x8_ptrs(
        [b, b.add(CHUNK_LEN), b.add(2*CHUNK_LEN), b.add(3*CHUNK_LEN),
         b.add(4*CHUNK_LEN), b.add(5*CHUNK_LEN), b.add(6*CHUNK_LEN), b.add(7*CHUNK_LEN)],
        key_words, base_counter, flags,
    )
}

/// Compresses `count` (`1..=8`) contiguous 1024-byte leaf chunks via 8-way AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn compress_n_avx2(
    data: &[u8], count: usize, key_words: &[u32; 8], base_counter: u64, flags: u32,
) -> [[u32; 8]; 8] {
    debug_assert!((1..=8).contains(&count) && data.len() >= count * CHUNK_LEN);
    let b = data.as_ptr();
    let p = |k: usize| if k < count { b.add(k * CHUNK_LEN) } else { b };
    compress_x8_ptrs([p(0),p(1),p(2),p(3),p(4),p(5),p(6),p(7)], key_words, base_counter, flags)
}
