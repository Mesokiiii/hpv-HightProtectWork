//! Runtime-dispatched ChaCha20 block, OTK, HChaCha20, and multi-block SIMD XOR entry points.

pub(super) use super::scalar::init_base_state;
pub use super::scalar::quarter_round;
pub(crate) use super::scalar::{chacha20_block_scalar, chacha20_xor_scalar, hchacha20_scalar};

use crate::lowlevel::arch::xor_in_place;
use crate::lowlevel::memory::zeroize::Zeroize;

/// Computes a single 64-byte ChaCha20 keystream block (RFC 8439 section 2.3).
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    #[cfg(target_arch = "x86_64")]
    {
        let ssse3 = crate::lowlevel::arch::has_ssse3();
        if crate::lowlevel::arch::cpu_features().avx2 && ssse3 {
            return unsafe { super::simd_1x::chacha20_block_avx2(key, counter, nonce) };
        }
        if ssse3 {
            return unsafe { super::simd_1x::chacha20_block_ssse3(key, counter, nonce) };
        }
    }
    chacha20_block_scalar(key, counter, nonce)
}

/// Computes the 32-byte Poly1305 one-time key (block 0 first 32 bytes) using SIMD when available.
pub(crate) fn chacha20_otk(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    #[cfg(target_arch = "x86_64")]
    {
        let ssse3 = crate::lowlevel::arch::has_ssse3();
        if crate::lowlevel::arch::cpu_features().avx2 && ssse3 {
            return unsafe { super::simd_1x::chacha20_otk_avx2(key, nonce) };
        }
        if ssse3 {
            return unsafe { super::simd_1x::chacha20_otk_ssse3(key, nonce) };
        }
    }
    let mut blk = chacha20_block_scalar(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk[..32]);
    blk.zeroize();
    otk
}

/// Derives a 256-bit subkey via HChaCha20 (draft-irtf-cfrg-xchacha section 2.2).
pub fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    #[cfg(target_arch = "x86_64")]
    {
        let ssse3 = crate::lowlevel::arch::has_ssse3();
        if crate::lowlevel::arch::cpu_features().avx2 && ssse3 {
            return unsafe { super::simd_1x::hchacha20_avx2(key, nonce16) };
        }
        if ssse3 {
            return unsafe { super::simd_1x::hchacha20_ssse3(key, nonce16) };
        }
    }
    hchacha20_scalar(key, nonce16)
}

/// Applies RFC 8439 ChaCha20 keystream in-place: AVX2 (8x) -> SSSE3 (4x) -> 1x SIMD -> scalar.
pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    if data.len() <= 64 {
        let mut blk = chacha20_block(key, counter, nonce);
        xor_in_place(data, &blk[..data.len()]);
        blk.zeroize();
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ssse3 = crate::lowlevel::arch::has_ssse3();
        if crate::lowlevel::arch::cpu_features().avx2 && ssse3 && data.len() > 256 {
            unsafe { super::avx2::chacha20_xor_avx2(key, nonce, counter, data) };
            return;
        }
        if ssse3 {
            unsafe { super::sse2::chacha20_xor_ssse3(key, nonce, counter, data) };
            return;
        }
    }
    chacha20_xor_scalar(key, nonce, counter, data);
}

/// Computes block-0 Poly1305 OTK and XORs `data` from counter 1, fusing block 0 on SIMD.
pub(crate) fn chacha20_otk_and_xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) -> [u8; 32] {
    #[cfg(target_arch = "x86_64")]
    if data.len() > 64 {
        let ssse3 = crate::lowlevel::arch::has_ssse3();
        if crate::lowlevel::arch::cpu_features().avx2 && ssse3 && data.len() > 192 {
            return unsafe { super::avx2::chacha20_otk_and_xor_avx2(key, nonce, data) };
        }
        if ssse3 {
            return unsafe { super::sse2::chacha20_otk_and_xor_ssse3(key, nonce, data) };
        }
    }
    let otk = chacha20_otk(key, nonce);
    chacha20_xor(key, nonce, 1, data);
    otk
}
