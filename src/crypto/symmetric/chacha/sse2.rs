//! SSSE3/SSE2 4-block (256-byte/iteration) ChaCha20 XOR and fused OTK+XOR (x86_64).

use super::core::init_base_state;
use super::simd_1x::chacha20_block_ssse3;
use super::sse2_ops::{chacha20_4x_core, transpose_store_256, transpose_xor_256};
use crate::lowlevel::arch::xor_in_place;
use crate::lowlevel::memory::zeroize::Zeroize;

/// Applies RFC 8439 ChaCha20 keystream in-place using 4-block SSSE3/SSE2 SIMD (256B/iter).
///
/// # Safety
/// Caller must guarantee runtime SSE2 + SSSE3 CPU support via `has_ssse3()`.
#[target_feature(enable = "sse2,ssse3")]
pub(crate) unsafe fn chacha20_xor_ssse3(
    key: &[u8; 32],
    nonce: &[u8; 12],
    counter: u32,
    data: &mut [u8],
) {
    let mut base = init_base_state(key, nonce);
    let mut ctr = counter;
    let mut offset = 0usize;
    let len = data.len();

    while len - offset >= 256 {
        let x = chacha20_4x_core(&base, ctr);
        transpose_xor_256(&x, data.as_mut_ptr().add(offset));
        ctr = ctr.wrapping_add(4);
        offset += 256;
    }

    let rem = len - offset;
    if rem > 64 {
        let x = chacha20_4x_core(&base, ctr);
        let mut ks = [0u64; 32];
        transpose_store_256(&x, ks.as_mut_ptr() as *mut u8);
        let ks_bytes = core::slice::from_raw_parts(ks.as_ptr() as *const u8, rem);
        xor_in_place(&mut data[offset..], ks_bytes);
        ks.zeroize();
    } else if rem > 0 {
        let mut blk = chacha20_block_ssse3(key, ctr, nonce);
        xor_in_place(&mut data[offset..], &blk[..rem]);
        blk.zeroize();
    }
    base.zeroize();
}

/// Fused SSSE3/SSE2 Poly1305 OTK derivation (counter 0) + ChaCha20 XOR (counters 1..N).
///
/// # Safety
/// Caller must guarantee runtime SSE2 + SSSE3 CPU support via `has_ssse3()`.
#[target_feature(enable = "sse2,ssse3")]
pub(crate) unsafe fn chacha20_otk_and_xor_ssse3(
    key: &[u8; 32],
    nonce: &[u8; 12],
    data: &mut [u8],
) -> [u8; 32] {
    let mut base = init_base_state(key, nonce);
    let x0 = chacha20_4x_core(&base, 0);
    let mut ks = [0u64; 32];
    transpose_store_256(&x0, ks.as_mut_ptr() as *mut u8);
    let ks_bytes = core::slice::from_raw_parts(ks.as_ptr() as *const u8, 256);

    let mut otk = [0u8; 32];
    otk.copy_from_slice(&ks_bytes[..32]);
    let first = data.len().min(192);
    xor_in_place(&mut data[..first], &ks_bytes[64..64 + first]);
    ks.zeroize();
    base.zeroize();

    if data.len() > 192 {
        chacha20_xor_ssse3(key, nonce, 4, &mut data[192..]);
    }
    otk
}
