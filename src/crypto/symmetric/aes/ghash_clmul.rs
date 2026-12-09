//! Hardware PCLMULQDQ (x86_64 `pclmulqdq,sse2,ssse3`) GF(2^128) & 4-block aggregated GHASH.

use core::arch::x86_64::{
    __m128i, _mm_loadu_si128, _mm_set_epi64x, _mm_setzero_si128, _mm_shuffle_epi8,
    _mm_storeu_si128, _mm_xor_si128,
};

use super::ghash_clmul_ops::{
    bswap_mask, fold_xor64, ghash_4blocks, mul_shifted, poly_lo, shift_mod_p_star,
};

#[inline]
#[target_feature(enable = "pclmulqdq,sse2,ssse3")]
unsafe fn absorb_padded(
    mut y: __m128i,
    data: &[u8],
    hp: &[__m128i; 4],
    hx: &[__m128i; 4],
    bswap: __m128i,
    poly: __m128i,
) -> __m128i {
    let (ptr, len) = (data.as_ptr(), data.len());
    let mut off = 0usize;
    while off + 64 <= len {
        let p = ptr.add(off);
        let x = [
            _mm_shuffle_epi8(_mm_loadu_si128(p as *const __m128i), bswap),
            _mm_shuffle_epi8(_mm_loadu_si128(p.add(16) as *const __m128i), bswap),
            _mm_shuffle_epi8(_mm_loadu_si128(p.add(32) as *const __m128i), bswap),
            _mm_shuffle_epi8(_mm_loadu_si128(p.add(48) as *const __m128i), bswap),
        ];
        y = ghash_4blocks(y, x, hp, hx, poly);
        off += 64;
    }
    while off + 16 <= len {
        let x = _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(off) as *const __m128i), bswap);
        y = mul_shifted(_mm_xor_si128(y, x), hp[0], hx[0], poly);
        off += 16;
    }
    if off < len {
        let mut tail = [0u8; 16];
        tail[..len - off].copy_from_slice(&data[off..]);
        let x = _mm_shuffle_epi8(_mm_loadu_si128(tail.as_ptr() as *const __m128i), bswap);
        y = mul_shifted(_mm_xor_si128(y, x), hp[0], hx[0], poly);
    }
    y
}

/// Hardware GF(2^128) multiply matching NIST SP 800-38D `gf128_mul(x, y)` bit-for-byte.
///
/// # Safety
/// Caller must ensure `pclmulqdq`, `sse2`, and `ssse3` CPU features are enabled.
#[target_feature(enable = "pclmulqdq,sse2,ssse3")]
pub unsafe fn clmul_gf128_mul(x: [u8; 16], y: [u8; 16]) -> [u8; 16] {
    let (bswap, poly) = (bswap_mask(), poly_lo());
    let a = _mm_shuffle_epi8(_mm_loadu_si128(x.as_ptr() as *const __m128i), bswap);
    let b = _mm_shuffle_epi8(_mm_loadu_si128(y.as_ptr() as *const __m128i), bswap);
    let b_hat = shift_mod_p_star(b);
    let z = mul_shifted(a, b_hat, fold_xor64(b_hat), poly);
    let mut out = [0u8; 16];
    _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, _mm_shuffle_epi8(z, bswap));
    out
}

/// Precomputes reflected pre-shifted GHASH powers `[H^1, H^2, H^3, H^4]` for 4-block GHASH.
///
/// # Safety
/// Caller must ensure `pclmulqdq`, `sse2`, and `ssse3` CPU features are enabled.
#[target_feature(enable = "pclmulqdq,sse2,ssse3")]
pub unsafe fn precompute_h_powers(h: &[u8; 16]) -> [[u8; 16]; 4] {
    let (bswap, poly) = (bswap_mask(), poly_lo());
    let h1_ref = _mm_shuffle_epi8(_mm_loadu_si128(h.as_ptr() as *const __m128i), bswap);
    let h1_hat = shift_mod_p_star(h1_ref);
    let h1_x = fold_xor64(h1_hat);
    let h2_ref = mul_shifted(h1_ref, h1_hat, h1_x, poly);
    let h3_ref = mul_shifted(h2_ref, h1_hat, h1_x, poly);
    let h4_ref = mul_shifted(h3_ref, h1_hat, h1_x, poly);
    let hats = [
        h1_hat,
        shift_mod_p_star(h2_ref),
        shift_mod_p_star(h3_ref),
        shift_mod_p_star(h4_ref),
    ];
    let mut out = [[0u8; 16]; 4];
    for i in 0..4 {
        _mm_storeu_si128(out[i].as_mut_ptr() as *mut __m128i, hats[i]);
    }
    out
}

/// Computes GHASH(H, aad, ct) using precomputed `[H^1..H^4]` and 4-block aggregated Karatsuba.
///
/// # Safety
/// Caller must ensure `pclmulqdq`, `sse2`, and `ssse3` CPU features are enabled.
#[target_feature(enable = "pclmulqdq,sse2,ssse3")]
pub unsafe fn ghash_clmul_tag(h_pow: &[[u8; 16]; 4], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let (bswap, poly) = (bswap_mask(), poly_lo());
    let hp = [
        _mm_loadu_si128(h_pow[0].as_ptr() as *const __m128i),
        _mm_loadu_si128(h_pow[1].as_ptr() as *const __m128i),
        _mm_loadu_si128(h_pow[2].as_ptr() as *const __m128i),
        _mm_loadu_si128(h_pow[3].as_ptr() as *const __m128i),
    ];
    let hx = [fold_xor64(hp[0]), fold_xor64(hp[1]), fold_xor64(hp[2]), fold_xor64(hp[3])];

    let mut y = _mm_setzero_si128();
    y = absorb_padded(y, aad, &hp, &hx, bswap, poly);
    y = absorb_padded(y, ct, &hp, &hx, bswap, poly);
    let aad_bits = (aad.len() as u64).wrapping_mul(8);
    let ct_bits = (ct.len() as u64).wrapping_mul(8);
    let lens = _mm_set_epi64x(aad_bits as i64, ct_bits as i64);
    y = mul_shifted(_mm_xor_si128(y, lens), hp[0], hx[0], poly);

    let mut out = [0u8; 16];
    _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, _mm_shuffle_epi8(y, bswap));
    out
}
