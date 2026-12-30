//! Stitched 8-block AES-NI + H^1..H^8 PCLMULQDQ single-pass AES-256-GCM (`aes,pclmulqdq,sse2,ssse3`).
//!
//! Dispatches the 128-byte body to the zero-spill `stitched_loop_xmm` inline `asm!` kernel,
//! interleaving 8-block Karatsuba GHASH inside the 14 unrolled AES-256 rounds with ONE reduction/128B.

use core::arch::x86_64::{_mm_set_epi32, _mm_setzero_si128, _mm_shuffle_epi8};

use super::gcm_scalar::check_gcm_lens;
use super::ghash_clmul_8x::{absorb_padded_8x, ghash_nblocks_ptr};
use super::ghash_clmul_ops::{bswap_mask, poly_lo};
use super::stitched_asm::stitched_loop_xmm;
use super::stitched_ops::{
    ctr_bswap_mask, ctr_le_xmm, encrypt_first_8_xmm, tail_and_tag_xmm,
};
use crate::crypto::symmetric::AeadError;
use crate::lowlevel::{
    ct::compare::ct_eq_16,
    memory::zeroize::{zeroize_slice, Zeroize},
};

/// Encrypts `buf` in-place via stitched 8-block AES-NI + H1..H8 PCLMULQDQ, returning the tag.
///
/// # Safety
/// Caller must ensure `aes`, `pclmulqdq`, `sse2`, and `ssse3` CPU features are enabled.
#[target_feature(enable = "aes,pclmulqdq,sse2,ssse3")]
pub unsafe fn aes256_gcm_seal_stitched(
    rk: &[[u8; 16]; 15], h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8],
    nonce: &[u8; 12], counter_start: u32, aad: &[u8], buf: &mut [u8],
) -> [u8; 16] {
    check_gcm_lens(aad.len(), buf.len());
    let (bswap, poly, cbs, inc1) = (bswap_mask(), poly_lo(), ctr_bswap_mask(), _mm_set_epi32(1, 0, 0, 0));
    let j0 = _mm_shuffle_epi8(ctr_le_xmm(nonce, counter_start.wrapping_sub(1)), cbs);
    let mut ctr_le = ctr_le_xmm(nonce, counter_start);
    let mut y = absorb_padded_8x(_mm_setzero_si128(), aad, h_pow, h_mid, bswap, poly);
    let (ptr, len) = (buf.as_mut_ptr(), buf.len());
    let mut off = 0usize;
    if len >= 128 {
        encrypt_first_8_xmm(rk, &mut ctr_le, inc1, cbs, ptr);
        off = 128;
        let n_iters = (len - 128) >> 7;
        if n_iters > 0 {
            stitched_loop_xmm(rk, h_pow, h_mid, ptr, ptr.add(128), n_iters, &mut ctr_le, &mut y);
            off += n_iters << 7;
        }
        y = ghash_nblocks_ptr::<8, 0>(y, ptr.add(off - 128), h_pow, h_mid, bswap, poly);
    }
    tail_and_tag_xmm::<true>(rk, h_pow, h_mid, y, ctr_le, inc1, cbs, j0, bswap, poly, aad.len(), buf, off)
}

/// Decrypts `buf` in-place via stitched 8-block AES-NI + H1..H8 PCLMULQDQ, verifies `tag` in
/// constant time, and zeroizes `buf` on `AuthFailed`.
///
/// # Safety
/// Caller must ensure `aes`, `pclmulqdq`, `sse2`, and `ssse3` CPU features are enabled.
#[target_feature(enable = "aes,pclmulqdq,sse2,ssse3")]
pub unsafe fn aes256_gcm_open_stitched(
    rk: &[[u8; 16]; 15], h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8],
    nonce: &[u8; 12], counter_start: u32, aad: &[u8], buf: &mut [u8], tag: &[u8; 16],
) -> Result<(), AeadError> {
    check_gcm_lens(aad.len(), buf.len());
    let (bswap, poly, cbs, inc1) = (bswap_mask(), poly_lo(), ctr_bswap_mask(), _mm_set_epi32(1, 0, 0, 0));
    let j0 = _mm_shuffle_epi8(ctr_le_xmm(nonce, counter_start.wrapping_sub(1)), cbs);
    let mut ctr_le = ctr_le_xmm(nonce, counter_start);
    let mut y = absorb_padded_8x(_mm_setzero_si128(), aad, h_pow, h_mid, bswap, poly);
    let (ptr, len) = (buf.as_mut_ptr(), buf.len());
    let n_iters = len >> 7;
    if n_iters > 0 {
        stitched_loop_xmm(rk, h_pow, h_mid, ptr, ptr, n_iters, &mut ctr_le, &mut y);
    }
    let off = n_iters << 7;
    let mut expected = tail_and_tag_xmm::<false>(rk, h_pow, h_mid, y, ctr_le, inc1, cbs, j0, bswap, poly, aad.len(), buf, off);
    let valid = ct_eq_16(&expected, tag);
    expected.zeroize();
    if !valid {
        zeroize_slice(buf);
        return Err(AeadError::AuthFailed);
    }
    Ok(())
}
