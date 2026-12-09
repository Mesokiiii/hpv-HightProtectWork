//! AVX2 vectorized `SampleNTT` rejection sampling (`rej_uniform_block_avx2`) for ML-KEM-1024.
//!
//! Unpacks 7 x 24 bytes (= 112 12-bit candidates per 168-byte SHAKE128 block), filters `< Q`
//! in parallel across 16 lanes, and compacts accepted coefficients via an L1-resident 2 KB LUT.

use core::arch::x86_64::{
    __m128i, _mm256_castsi256_si128, _mm256_cmpgt_epi16, _mm256_extracti128_si256,
    _mm256_set1_epi16, _mm_add_epi8, _mm_loadl_epi64, _mm_loadu_si128, _mm_movemask_epi8,
    _mm_packs_epi16, _mm_set1_epi8, _mm_shuffle_epi8, _mm_srli_si128, _mm_storeu_si128,
    _mm_unpacklo_epi8,
};

use super::super::params::{K, N, Q};
use super::super::polyvec::PolyVec;
use super::codec_tables::{load_u8x32, UNPACK12_SHUF};
use super::pack12_avx2::unpack_24_bytes_12;

/// 2 KB L1-resident compact-index LUT: for every 8-bit acceptance mask, stores the
/// ordered lane indices `0..7` of set bits for `pshufb` compaction of 8 `i16` values.
const fn build_rej_idx_lut() -> [[u8; 8]; 256] {
    let mut lut = [[0u8; 8]; 256];
    let mut mask = 0usize;
    while mask < 256 {
        let mut pos = 0usize;
        let mut bit = 0usize;
        while bit < 8 {
            if (mask & (1 << bit)) != 0 {
                lut[mask][pos] = bit as u8;
                pos += 1;
            }
            bit += 1;
        }
        mask += 1;
    }
    lut
}

static REJ_IDX_LUT: [[u8; 8]; 256] = build_rej_idx_lut();

/// Compacts accepted lanes of an 8 x `i16` vector according to `mask8` and stores at `dst[c..]`.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn store_compact_8(
    vals: __m128i,
    mask8: usize,
    ones: __m128i,
    dst: *mut i16,
    c: usize,
) -> usize {
    let pop = (mask8 as u32).count_ones() as usize;
    let idx = _mm_loadl_epi64(REJ_IDX_LUT[mask8].as_ptr() as *const __m128i);
    let idx2 = _mm_add_epi8(idx, idx);
    let shuf = _mm_unpacklo_epi8(idx2, _mm_add_epi8(idx2, ones));
    let packed = _mm_shuffle_epi8(vals, shuf);
    if c <= N - 8 {
        _mm_storeu_si128(dst.add(c) as *mut __m128i, packed);
        c + pop
    } else {
        let mut tmp = [0i16; 8];
        _mm_storeu_si128(tmp.as_mut_ptr() as *mut __m128i, packed);
        let take = pop.min(N - c);
        core::ptr::copy_nonoverlapping(tmp.as_ptr(), dst.add(c), take);
        c + take
    }
}

/// AVX2 rejection sampling of one 168-byte SHAKE128 block (`7 x 24` bytes = 112 candidates)
/// into `coeffs[c..N]`. Operates strictly on public matrix `A` bytes; bit-identical to scalar.
#[target_feature(enable = "avx2")]
pub unsafe fn rej_uniform_block_avx2(
    coeffs: &mut [i16; N],
    mut c: usize,
    block: &[u8; 168],
) -> usize {
    if c >= N {
        return c;
    }
    let v_q = _mm256_set1_epi16(Q);
    let mask_0fff = _mm256_set1_epi16(0x0FFF);
    let shuf = load_u8x32(&UNPACK12_SHUF);
    let ones = _mm_set1_epi8(1);

    let sp = block.as_ptr();
    let dp = coeffs.as_mut_ptr();

    for k in 0..7usize {
        let base = 24 * k;
        let lo12 = _mm_loadu_si128(sp.add(base) as *const __m128i);
        let hi12 = if k < 6 {
            _mm_loadu_si128(sp.add(base + 12) as *const __m128i)
        } else {
            _mm_srli_si128(_mm_loadu_si128(sp.add(152) as *const __m128i), 4)
        };
        let vals = unpack_24_bytes_12(lo12, hi12, shuf, mask_0fff);
        let cmp = _mm256_cmpgt_epi16(v_q, vals);
        let m16 = _mm_movemask_epi8(_mm_packs_epi16(
            _mm256_castsi256_si128(cmp),
            _mm256_extracti128_si256(cmp, 1),
        )) as u32;

        c = store_compact_8(_mm256_castsi256_si128(vals), (m16 & 0xFF) as usize, ones, dp, c);
        if c == N {
            return N;
        }
        c = store_compact_8(_mm256_extracti128_si256(vals, 1), (m16 >> 8) as usize, ones, dp, c);
        if c == N {
            return N;
        }
    }
    c
}

/// Runs AVX2 rejection sampling across all incomplete lanes of a 4-way SHAKE128 squeeze
/// in a single `#[target_feature(enable = "avx2")]` invocation.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn rej_uniform_x4_avx2(
    out: &mut PolyVec,
    counts: &mut [usize; K],
    blocks: &[[u8; 168]; K],
) {
    for lane in 0..K {
        if counts[lane] < N {
            counts[lane] = rej_uniform_block_avx2(&mut out.0[lane].0, counts[lane], &blocks[lane]);
        }
    }
}
