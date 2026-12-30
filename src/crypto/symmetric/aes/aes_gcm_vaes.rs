//! Stitched 256-bit YMM VAES + H^1..H^8 VPCLMULQDQ single-pass AES-256-GCM.
//!
//! Uses an 8-YMM (16-block = 256B) zero-spill inline `asm!` loop (`vaes_loop_16x`) that saturates
//! both VAES pipes while running two 8-block VPCLMULQDQ GHASH passes inside the 14 AES rounds.

use core::arch::x86_64::{_mm256_castsi256_si128, _mm_set_epi32, _mm_setzero_si128, _mm_shuffle_epi8};

use super::gcm_scalar::check_gcm_lens;
use super::ghash_clmul_8x::absorb_padded_8x;
use super::ghash_clmul_ops::{bswap_mask, poly_lo};
use super::stitched_ops::{
    ctr_bswap_mask, ctr_le_xmm, encrypt_one_xmm, tail_and_tag_xmm, tail_with_ej0_xmm,
};
use super::vaes_asm::vaes_loop_16x;
use super::vaes_ops::{
    bswap_mask_256, ctr_bswap_mask_256, ctr_init_256, ghash_8ptr_256, vaes_ctr4_with_j0, vaes_ctr8,
};
use crate::crypto::symmetric::AeadError;
use crate::lowlevel::{
    ct::compare::ct_eq_16,
    memory::zeroize::{zeroize_slice, Zeroize},
};

/// Encrypts `buf` in-place via 8-YMM (16-block) stitched VAES + H1..H8 VPCLMULQDQ.
///
/// # Safety
/// Caller must ensure `avx2`, `vaes`, `vpclmulqdq`, `aes`, `pclmulqdq`, `ssse3`, `sse2`.
#[target_feature(enable = "avx2,vaes,vpclmulqdq,aes,pclmulqdq,ssse3,sse2")]
pub unsafe fn aes256_gcm_seal_vaes(
    rk: &[[u8; 16]; 15], h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8],
    nonce: &[u8; 12], counter_start: u32, aad: &[u8], buf: &mut [u8],
) -> [u8; 16] {
    check_gcm_lens(aad.len(), buf.len());
    let (bswap128, poly, cbs128) = (bswap_mask(), poly_lo(), ctr_bswap_mask());
    let (bswap256, cbs256) = (bswap_mask_256(), ctr_bswap_mask_256());
    let j0 = _mm_shuffle_epi8(ctr_le_xmm(nonce, counter_start.wrapping_sub(1)), cbs128);
    let (mut ctr256, inc2) = ctr_init_256(nonce, counter_start);
    let mut y = absorb_padded_8x(_mm_setzero_si128(), aad, h_pow, h_mid, bswap128, poly);
    let (ptr, len) = (buf.as_mut_ptr(), buf.len());
    let mut off = 0usize;
    if len >= 256 {
        vaes_ctr8(rk, &mut ctr256, inc2, cbs256, ptr);
        off = 256;
        let n256 = (len - 256) >> 8;
        if n256 > 0 {
            vaes_loop_16x(rk, h_pow, h_mid, ptr, ptr.add(256), n256, &mut ctr256, bswap256, &mut y);
            off += n256 << 8;
        }
        y = ghash_8ptr_256(y, ptr.add(off - 256), bswap256, h_pow, h_mid, poly);
        y = ghash_8ptr_256(y, ptr.add(off - 128), bswap256, h_pow, h_mid, poly);
    }
    let e_j0 = if off + 128 <= len {
        let ej = vaes_ctr4_with_j0(rk, &mut ctr256, inc2, cbs256, j0, ptr.add(off));
        y = ghash_8ptr_256(y, ptr.add(off), bswap256, h_pow, h_mid, poly);
        off += 128;
        ej
    } else {
        encrypt_one_xmm(rk, j0)
    };
    tail_with_ej0_xmm::<true>(
        rk, h_pow, h_mid, y, _mm256_castsi256_si128(ctr256), _mm_set_epi32(1, 0, 0, 0),
        cbs128, e_j0, bswap128, poly, aad.len(), buf, off,
    )
}

/// Decrypts `buf` in-place via 8-YMM (16-block) stitched VAES + H1..H8 VPCLMULQDQ, verifies
/// `tag` in constant time, and zeroizes `buf` on `AuthFailed`.
///
/// # Safety
/// Caller must ensure `avx2`, `vaes`, `vpclmulqdq`, `aes`, `pclmulqdq`, `ssse3`, `sse2`.
#[target_feature(enable = "avx2,vaes,vpclmulqdq,aes,pclmulqdq,ssse3,sse2")]
pub unsafe fn aes256_gcm_open_vaes(
    rk: &[[u8; 16]; 15], h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8],
    nonce: &[u8; 12], counter_start: u32, aad: &[u8], buf: &mut [u8], tag: &[u8; 16],
) -> Result<(), AeadError> {
    check_gcm_lens(aad.len(), buf.len());
    let (bswap128, poly, cbs128) = (bswap_mask(), poly_lo(), ctr_bswap_mask());
    let (bswap256, cbs256) = (bswap_mask_256(), ctr_bswap_mask_256());
    let j0 = _mm_shuffle_epi8(ctr_le_xmm(nonce, counter_start.wrapping_sub(1)), cbs128);
    let (mut ctr256, inc2) = ctr_init_256(nonce, counter_start);
    let mut y = absorb_padded_8x(_mm_setzero_si128(), aad, h_pow, h_mid, bswap128, poly);
    let (ptr, len) = (buf.as_mut_ptr(), buf.len());
    let n256 = len >> 8;
    if n256 > 0 {
        vaes_loop_16x(rk, h_pow, h_mid, ptr, ptr, n256, &mut ctr256, bswap256, &mut y);
    }
    let mut off = n256 << 8;
    let mut expected = if off + 128 <= len {
        y = ghash_8ptr_256(y, ptr.add(off), bswap256, h_pow, h_mid, poly);
        let e_j0 = vaes_ctr4_with_j0(rk, &mut ctr256, inc2, cbs256, j0, ptr.add(off));
        off += 128;
        tail_with_ej0_xmm::<false>(
            rk, h_pow, h_mid, y, _mm256_castsi256_si128(ctr256), _mm_set_epi32(1, 0, 0, 0),
            cbs128, e_j0, bswap128, poly, aad.len(), buf, off,
        )
    } else {
        tail_and_tag_xmm::<false>(
            rk, h_pow, h_mid, y, _mm256_castsi256_si128(ctr256), _mm_set_epi32(1, 0, 0, 0),
            cbs128, j0, bswap128, poly, aad.len(), buf, off,
        )
    };
    let valid = ct_eq_16(&expected, tag);
    expected.zeroize();
    if !valid {
        zeroize_slice(buf);
        return Err(AeadError::AuthFailed);
    }
    Ok(())
}
