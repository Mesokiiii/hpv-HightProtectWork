//! 8-block aggregated PCLMULQDQ GHASH (`H^1..H^8` + pre-XORed Karatsuba middle factors).
//!
//! Stores `[H^8_hat..H^1_hat]` and `[Hm^8..Hm^1]` in descending order so block `i` pairs
//! directly with `h_pow[i]` / `h_mid[i]` using 3 `pclmulqdq` per block and ONE reduction / 128B.

use core::arch::x86_64::{
    __m128i, _mm_clmulepi64_si128, _mm_loadu_si128, _mm_set_epi64x, _mm_setzero_si128,
    _mm_shuffle_epi8, _mm_slli_si128, _mm_srli_si128, _mm_storeu_si128, _mm_xor_si128,
};

use super::ghash_clmul_ops::{
    bswap_mask, fold_xor64, mul_shifted, poly_lo, reduce_gf128, shift_mod_p_star,
};

/// Precomputes reflected pre-shifted `[H^8..H^1]` and Karatsuba middle factors `[Hm^8..Hm^1]`.
///
/// # Safety
/// Caller must ensure `pclmulqdq`, `sse2`, and `ssse3` CPU features are enabled.
#[target_feature(enable = "pclmulqdq,sse2,ssse3")]
pub unsafe fn precompute_h_powers_8x(h: &[u8; 16]) -> ([[u8; 16]; 8], [[u8; 16]; 8]) {
    let (bswap, poly) = (bswap_mask(), poly_lo());
    let h1_ref = _mm_shuffle_epi8(_mm_loadu_si128(h.as_ptr() as *const __m128i), bswap);
    let h1_hat = shift_mod_p_star(h1_ref);
    let h1_x = fold_xor64(h1_hat);

    let h2_ref = mul_shifted(h1_ref, h1_hat, h1_x, poly);
    let h2_hat = shift_mod_p_star(h2_ref);
    let h2_x = fold_xor64(h2_hat);

    let h3_ref = mul_shifted(h2_ref, h1_hat, h1_x, poly);
    let h4_ref = mul_shifted(h2_ref, h2_hat, h2_x, poly);
    let h4_hat = shift_mod_p_star(h4_ref);
    let h4_x = fold_xor64(h4_hat);

    let hats = [
        shift_mod_p_star(mul_shifted(h4_ref, h4_hat, h4_x, poly)), // H^8
        shift_mod_p_star(mul_shifted(h3_ref, h4_hat, h4_x, poly)), // H^7
        shift_mod_p_star(mul_shifted(h2_ref, h4_hat, h4_x, poly)), // H^6
        shift_mod_p_star(mul_shifted(h1_ref, h4_hat, h4_x, poly)), // H^5
        h4_hat,                                                    // H^4
        shift_mod_p_star(h3_ref),                                  // H^3
        h2_hat,                                                    // H^2
        h1_hat,                                                    // H^1
    ];
    let (mut h_pow, mut h_mid) = ([[0u8; 16]; 8], [[0u8; 16]; 8]);
    for i in 0..8 {
        _mm_storeu_si128(h_pow[i].as_mut_ptr() as *mut __m128i, hats[i]);
        _mm_storeu_si128(h_mid[i].as_mut_ptr() as *mut __m128i, fold_xor64(hats[i]));
    }
    (h_pow, h_mid)
}

/// Aggregated `N`-block Karatsuba GHASH (`N=8, BASE=0` or `N=4, BASE=4`), ONE reduction per call.
#[inline]
#[target_feature(enable = "pclmulqdq,sse2,ssse3")]
pub(super) unsafe fn ghash_nblocks_ptr<const N: usize, const BASE: usize>(
    y: __m128i, p: *const u8,
    h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8],
    bswap: __m128i, poly: __m128i,
) -> __m128i {
    let a0 = _mm_xor_si128(y, _mm_shuffle_epi8(_mm_loadu_si128(p as *const __m128i), bswap));
    let hp0 = _mm_loadu_si128(h_pow[BASE].as_ptr() as *const __m128i);
    let hm0 = _mm_loadu_si128(h_mid[BASE].as_ptr() as *const __m128i);
    let mut lo = _mm_clmulepi64_si128(a0, hp0, 0x00);
    let mut hi = _mm_clmulepi64_si128(a0, hp0, 0x11);
    let mut mid = _mm_clmulepi64_si128(fold_xor64(a0), hm0, 0x00);
    for i in 1..N {
        let ai = _mm_shuffle_epi8(_mm_loadu_si128(p.add(i * 16) as *const __m128i), bswap);
        let hpi = _mm_loadu_si128(h_pow[BASE + i].as_ptr() as *const __m128i);
        let hmi = _mm_loadu_si128(h_mid[BASE + i].as_ptr() as *const __m128i);
        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(ai, hpi, 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(ai, hpi, 0x11));
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(fold_xor64(ai), hmi, 0x00));
    }
    let m = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
    let d0 = _mm_xor_si128(lo, _mm_slli_si128(m, 8));
    let d1 = _mm_xor_si128(hi, _mm_srli_si128(m, 8));
    reduce_gf128(d1, d0, poly)
}

/// Absorbs arbitrary-length `data` (zero-padded to 16B) via 8-block, 4-block, and 1-block paths.
#[inline]
#[target_feature(enable = "pclmulqdq,sse2,ssse3")]
pub(super) unsafe fn absorb_padded_8x(
    mut y: __m128i, data: &[u8],
    h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8],
    bswap: __m128i, poly: __m128i,
) -> __m128i {
    let (ptr, len) = (data.as_ptr(), data.len());
    let mut off = 0usize;
    while off + 128 <= len {
        y = ghash_nblocks_ptr::<8, 0>(y, ptr.add(off), h_pow, h_mid, bswap, poly);
        off += 128;
    }
    if off + 64 <= len {
        y = ghash_nblocks_ptr::<4, 4>(y, ptr.add(off), h_pow, h_mid, bswap, poly);
        off += 64;
    }
    let h1 = _mm_loadu_si128(h_pow[7].as_ptr() as *const __m128i);
    let hm1 = _mm_loadu_si128(h_mid[7].as_ptr() as *const __m128i);
    while off + 16 <= len {
        let x = _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(off) as *const __m128i), bswap);
        y = mul_shifted(_mm_xor_si128(y, x), h1, hm1, poly);
        off += 16;
    }
    if off < len {
        let mut tail = [0u8; 16];
        tail[..len - off].copy_from_slice(&data[off..]);
        let x = _mm_shuffle_epi8(_mm_loadu_si128(tail.as_ptr() as *const __m128i), bswap);
        y = mul_shifted(_mm_xor_si128(y, x), h1, hm1, poly);
    }
    y
}

/// Computes GHASH(H, aad, ct) via precomputed 8-block `[H^8..H^1]` + `[Hm^8..Hm^1]` tables.
///
/// # Safety
/// Caller must ensure `pclmulqdq`, `sse2`, and `ssse3` CPU features are enabled.
#[target_feature(enable = "pclmulqdq,sse2,ssse3")]
pub unsafe fn ghash_clmul_8x_tag(
    h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8], aad: &[u8], ct: &[u8],
) -> [u8; 16] {
    let (bswap, poly) = (bswap_mask(), poly_lo());
    let mut y = absorb_padded_8x(_mm_setzero_si128(), aad, h_pow, h_mid, bswap, poly);
    y = absorb_padded_8x(y, ct, h_pow, h_mid, bswap, poly);
    let h1 = _mm_loadu_si128(h_pow[7].as_ptr() as *const __m128i);
    let hm1 = _mm_loadu_si128(h_mid[7].as_ptr() as *const __m128i);
    let lens = _mm_set_epi64x((aad.len() as u64).wrapping_mul(8) as i64, (ct.len() as u64).wrapping_mul(8) as i64);
    y = mul_shifted(_mm_xor_si128(y, lens), h1, hm1, poly);
    let mut out = [0u8; 16];
    _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, _mm_shuffle_epi8(y, bswap));
    out
}
