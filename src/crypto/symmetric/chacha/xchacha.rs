//! XChaCha20 extended-nonce (192-bit) stream cipher.

use super::core::{chacha20_xor, hchacha20};
use crate::lowlevel::memory::zeroize::Zeroize;

/// Derives the HChaCha20 subkey and 96-bit ChaCha20 sub-nonce from a 192-bit XChaCha20 nonce.
#[inline]
pub fn xchacha20_subkey_and_nonce(key: &[u8; 32], nonce: &[u8; 24]) -> ([u8; 32], [u8; 12]) {
    let n16: &[u8; 16] = nonce[..16].try_into().unwrap();
    let subkey = hchacha20(key, n16);

    let mut sub_nonce = [0u8; 12];
    sub_nonce[4..12].copy_from_slice(&nonce[16..24]);
    (subkey, sub_nonce)
}

/// Applies the XChaCha20 stream cipher in-place to `data` starting at block `counter`.
pub fn xchacha20_xor(key: &[u8; 32], nonce: &[u8; 24], counter: u32, data: &mut [u8]) {
    let (mut subkey, mut sub_nonce) = xchacha20_subkey_and_nonce(key, nonce);
    chacha20_xor(&subkey, &sub_nonce, counter, data);
    subkey.zeroize();
    sub_nonce.zeroize();
}
