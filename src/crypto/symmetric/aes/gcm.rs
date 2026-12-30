//! AES-256-GCM authenticated encryption (NIST SP 800-38D) with 96-bit nonces.
//!
//! Runtime-dispatches to single-pass stitched 8-block VAES+VPCLMULQDQ (256-bit YMM) or
//! stitched 8-block AES-NI+PCLMULQDQ (128-bit XMM) with constant-time bitsliced scalar fallback.

use core::fmt;
use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

#[cfg(target_arch = "x86_64")]
use super::{
    aes_gcm_stitched::{aes256_gcm_open_stitched, aes256_gcm_seal_stitched},
    aes_gcm_vaes::{aes256_gcm_open_vaes, aes256_gcm_seal_vaes},
    aesni::{aes256_encrypt_block_aesni, expand_key_256_aesni},
    ghash_clmul_8x::precompute_h_powers_8x,
};
use super::gcm_scalar::{check_gcm_lens, rk_to_bytes, scalar_open, scalar_seal};
use super::keysched::{aes256_encrypt_block, Aes256RoundKeys};
use crate::crypto::symmetric::AeadError;
use crate::lowlevel::memory::zeroize::Zeroize;

const MODE_SCALAR: u8 = 0;
#[cfg(target_arch = "x86_64")]
const MODE_AESNI_8X: u8 = 1;
#[cfg(target_arch = "x86_64")]
const MODE_VAES_8X: u8 = 2;

#[inline]
pub(crate) fn hw_aes_gcm_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let f = crate::lowlevel::arch::cpu_features();
        f.sse2 && f.aesni && f.pclmul && crate::lowlevel::arch::has_ssse3()
    }
    #[cfg(not(target_arch = "x86_64"))]
    { false }
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn hw_vaes_gcm_supported() -> bool {
    hw_aes_gcm_supported()
        && crate::lowlevel::arch::cpu_features().avx2
        && std::arch::is_x86_feature_detected!("vaes")
        && std::arch::is_x86_feature_detected!("vpclmulqdq")
}

/// Cache-line aligned AES-256-GCM cipher holding round keys and 8-block GHASH tables (`H^8..H^1`).
/// Zeroizes all secret key schedules and GHASH power tables via `Zeroize` and `Drop`.
#[repr(C, align(64))]
pub struct Aes256Gcm {
    rk_hw: [[u8; 16]; 15],
    h: [u8; 16],
    h_pow: [[u8; 16]; 8],
    h_mid: [[u8; 16]; 8],
    hw_mode: u8,
}

impl Aes256Gcm {
    /// Initializes AES-256-GCM from a 256-bit key, precomputing round keys and `[H^8..H^1]`.
    pub fn new(key: &[u8; 32]) -> Self {
        #[cfg(target_arch = "x86_64")]
        if hw_aes_gcm_supported() { return unsafe { Self::new_hw(key) }; }
        Self::new_scalar(key)
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) unsafe fn new_hw(key: &[u8; 32]) -> Self {
        Self::new_hw_mode(key, if hw_vaes_gcm_supported() { MODE_VAES_8X } else { MODE_AESNI_8X })
    }

    #[cfg(all(target_arch = "x86_64", test))]
    pub(crate) unsafe fn new_aesni_8x(key: &[u8; 32]) -> Self { Self::new_hw_mode(key, MODE_AESNI_8X) }

    #[cfg(target_arch = "x86_64")]
    unsafe fn new_hw_mode(key: &[u8; 32], hw_mode: u8) -> Self {
        let rk_hw = expand_key_256_aesni(key);
        let h = aes256_encrypt_block_aesni(&rk_hw, &[0u8; 16]);
        let (h_pow, h_mid) = precompute_h_powers_8x(&h);
        Self { rk_hw, h, h_pow, h_mid, hw_mode }
    }

    pub(crate) fn new_scalar(key: &[u8; 32]) -> Self {
        let rk = Aes256RoundKeys::new(key);
        let h = aes256_encrypt_block(rk.round_keys(), &[0u8; 16]);
        let rk_hw = rk_to_bytes(rk.round_keys());
        Self { rk_hw, h, h_pow: [[0u8; 16]; 8], h_mid: [[0u8; 16]; 8], hw_mode: MODE_SCALAR }
    }

    /// Returns `true` if this instance uses hardware AES-NI/VAES + PCLMULQDQ acceleration.
    #[inline]
    pub fn is_hardware_accelerated(&self) -> bool { self.hw_mode != MODE_SCALAR }

    #[cfg(test)]
    pub(super) fn is_zeroed(&self) -> bool {
        self.rk_hw.iter().all(|r| r == &[0u8; 16]) && self.h == [0u8; 16]
            && self.h_pow.iter().all(|p| p == &[0u8; 16])
            && self.h_mid.iter().all(|m| m == &[0u8; 16]) && self.hw_mode == MODE_SCALAR
    }

    /// Encrypts `buf` in-place under `nonce` and `aad`, returning the 16-byte GCM tag.
    #[inline]
    pub fn seal_in_place(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
        check_gcm_lens(aad.len(), buf.len());
        #[cfg(target_arch = "x86_64")]
        match self.hw_mode {
            MODE_VAES_8X => return unsafe { aes256_gcm_seal_vaes(&self.rk_hw, &self.h_pow, &self.h_mid, nonce, 2, aad, buf) },
            MODE_AESNI_8X => return unsafe { aes256_gcm_seal_stitched(&self.rk_hw, &self.h_pow, &self.h_mid, nonce, 2, aad, buf) },
            _ => {}
        }
        scalar_seal(&self.rk_hw, self.h, nonce, aad, buf)
    }

    /// Verifies `tag` in constant time and decrypts `buf` in-place (zeroizing `buf` on failure).
    #[inline]
    pub fn open_in_place(
        &self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8], tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        check_gcm_lens(aad.len(), buf.len());
        #[cfg(target_arch = "x86_64")]
        match self.hw_mode {
            MODE_VAES_8X => return unsafe { aes256_gcm_open_vaes(&self.rk_hw, &self.h_pow, &self.h_mid, nonce, 2, aad, buf, tag) },
            MODE_AESNI_8X => return unsafe { aes256_gcm_open_stitched(&self.rk_hw, &self.h_pow, &self.h_mid, nonce, 2, aad, buf, tag) },
            _ => {}
        }
        scalar_open(&self.rk_hw, self.h, nonce, aad, buf, tag)
    }
}

impl Zeroize for Aes256Gcm {
    fn zeroize(&mut self) {
        self.rk_hw.zeroize();
        self.h.zeroize();
        self.h_pow.zeroize();
        self.h_mid.zeroize();
        unsafe { write_volatile(&mut self.hw_mode, MODE_SCALAR) };
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for Aes256Gcm {
    fn drop(&mut self) { self.zeroize(); }
}

impl fmt::Debug for Aes256Gcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aes256Gcm").field("use_hw", &(self.hw_mode != MODE_SCALAR)).finish_non_exhaustive()
    }
}
