//! AVX2 8-block (512-byte/iteration) ChaCha20 XOR and fused OTK+XOR (x86_64).

use super::avx2_core::chacha20_8x_core;
use super::avx2_xpose::{
    transpose_otk_xor_448, transpose_otk_xor_partial, transpose_xor_512, transpose_xor_partial_512,
};
use super::core::init_base_state;
use super::simd_1x::chacha20_block_avx2;
use super::sse2::chacha20_xor_ssse3;
use crate::lowlevel::arch::xor_in_place;
use crate::lowlevel::memory::zeroize::Zeroize;

#[inline]
#[target_feature(enable = "avx2,ssse3")]
unsafe fn finish_tail_avx2(
    base: &[u32; 16],
    key: &[u8; 32],
    nonce: &[u8; 12],
    ctr: u32,
    tail: &mut [u8],
) {
    let rem = tail.len();
    if rem > 256 {
        let x = chacha20_8x_core(base, ctr);
        transpose_xor_partial_512(&x, tail.as_mut_ptr(), rem);
    } else if rem > 64 {
        chacha20_xor_ssse3(key, nonce, ctr, tail);
    } else if rem > 0 {
        let mut blk = chacha20_block_avx2(key, ctr, nonce);
        xor_in_place(tail, &blk[..rem]);
        blk.zeroize();
    }
}

/// Applies RFC 8439 ChaCha20 keystream in-place using 8-block zero-spill AVX2 SIMD (512B/iter).
///
/// # Safety
/// Caller must guarantee runtime AVX2 + SSSE3 CPU support via `cpu_features().avx2`.
#[target_feature(enable = "avx2,ssse3")]
pub(crate) unsafe fn chacha20_xor_avx2(
    key: &[u8; 32],
    nonce: &[u8; 12],
    counter: u32,
    data: &mut [u8],
) {
    let mut base = init_base_state(key, nonce);
    let mut ctr = counter;
    let mut offset = 0usize;
    let len = data.len();

    while len - offset >= 512 {
        let x = chacha20_8x_core(&base, ctr);
        transpose_xor_512(&x, data.as_mut_ptr().add(offset));
        ctr = ctr.wrapping_add(8);
        offset += 512;
    }

    if offset < len {
        finish_tail_avx2(&base, key, nonce, ctr, &mut data[offset..]);
    }
    base.zeroize();
}

/// Fused AVX2 Poly1305 OTK derivation (counter 0) + ChaCha20 XOR (counters 1..N).
///
/// Computes block 0 alongside blocks 1..7 in a single 8-block AVX2 batch, eliminating a
/// separate ChaCha20 block call on the AEAD seal hot path.
///
/// # Safety
/// Caller must guarantee runtime AVX2 + SSSE3 CPU support via `cpu_features().avx2`.
#[target_feature(enable = "avx2,ssse3")]
pub(crate) unsafe fn chacha20_otk_and_xor_avx2(
    key: &[u8; 32],
    nonce: &[u8; 12],
    data: &mut [u8],
) -> [u8; 32] {
    let mut base = init_base_state(key, nonce);
    let mut otk = [0u8; 32];
    let len = data.len();

    let x0 = chacha20_8x_core(&base, 0);
    if len < 448 {
        transpose_otk_xor_partial(&x0, otk.as_mut_ptr(), data.as_mut_ptr(), len);
        base.zeroize();
        return otk;
    }

    transpose_otk_xor_448(&x0, otk.as_mut_ptr(), data.as_mut_ptr());
    let mut ctr = 8u32;
    let mut offset = 448usize;

    while len - offset >= 512 {
        let x = chacha20_8x_core(&base, ctr);
        transpose_xor_512(&x, data.as_mut_ptr().add(offset));
        ctr = ctr.wrapping_add(8);
        offset += 512;
    }

    if offset < len {
        finish_tail_avx2(&base, key, nonce, ctr, &mut data[offset..]);
    }
    base.zeroize();
    otk
}
