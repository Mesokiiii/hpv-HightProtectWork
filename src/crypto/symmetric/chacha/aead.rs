//! RFC 8439 ChaCha20-Poly1305 and XChaCha20-Poly1305 in-place and zero-scratch AEADs.

use super::core::{chacha20_otk, chacha20_otk_and_xor, chacha20_xor};
use super::poly1305::Poly1305;
use super::xchacha::xchacha20_subkey_and_nonce;
use crate::crypto::symmetric::AeadError;
use crate::lowlevel::ct::compare::ct_eq_slice;
use crate::lowlevel::memory::zeroize::{zeroize_slice, Zeroize};

/// RFC 8439 max plaintext/ciphertext length (`(2^32 - 1) * 64` bytes; counter 0 reserved for OTK).
const MAX_CHACHA_PT_LEN: u64 = ((1u64 << 32) - 1) * 64;

#[inline(always)]
fn check_chacha_pt_len(len: usize) {
    assert!((len as u64) <= MAX_CHACHA_PT_LEN, "ChaCha20-Poly1305 length exceeds RFC 8439 limit");
}

fn poly1305_aead_tag_with_otk(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    mac.update(aad);
    mac.pad16();
    mac.update(ciphertext);
    mac.pad16();
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(&lens);
    mac.finalize()
}

/// Computes the AEAD Poly1305 tag using 4-register SIMD block-0 OTK derivation.
fn poly1305_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut otk = chacha20_otk(key, nonce);
    let tag = poly1305_aead_tag_with_otk(&otk, aad, ciphertext);
    otk.zeroize();
    tag
}

/// Encrypts `buf` in-place using RFC 8439 ChaCha20-Poly1305 (96-bit nonce) and returns the tag.
pub fn chacha20_poly1305_seal_in_place(
    key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buf: &mut [u8],
) -> [u8; 16] {
    check_chacha_pt_len(buf.len());
    let mut otk = chacha20_otk_and_xor(key, nonce, buf);
    let tag = poly1305_aead_tag_with_otk(&otk, aad, buf);
    otk.zeroize();
    tag
}

/// Verifies `tag` in constant time and decrypts `buf` in-place (RFC 8439 ChaCha20-Poly1305).
/// Zeroizes `buf` on authentication failure (strict verify-then-decrypt).
pub fn chacha20_poly1305_open_in_place(
    key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buf: &mut [u8], tag: &[u8; 16],
) -> Result<(), AeadError> {
    check_chacha_pt_len(buf.len());
    let mut expected = poly1305_aead_tag(key, nonce, aad, buf);
    let valid = ct_eq_slice(&expected, tag);
    expected.zeroize();
    if !valid {
        zeroize_slice(buf);
        return Err(AeadError::AuthFailed);
    }
    chacha20_xor(key, nonce, 1, buf);
    Ok(())
}

/// Encrypts `buf` in-place using XChaCha20-Poly1305 (192-bit nonce) and returns the 16-byte tag.
pub fn seal_in_place(
    key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buf: &mut [u8],
) -> [u8; 16] {
    let (mut subkey, mut sub_nonce) = xchacha20_subkey_and_nonce(key, nonce);
    let tag = chacha20_poly1305_seal_in_place(&subkey, &sub_nonce, aad, buf);
    subkey.zeroize();
    sub_nonce.zeroize();
    tag
}

/// Verifies `tag` in constant time and decrypts `buf` in-place using XChaCha20-Poly1305.
/// Zeroizes `buf` on authentication failure (strict verify-then-decrypt).
pub fn open_in_place(
    key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buf: &mut [u8], tag: &[u8; 16],
) -> Result<(), AeadError> {
    let (mut subkey, mut sub_nonce) = xchacha20_subkey_and_nonce(key, nonce);
    let res = chacha20_poly1305_open_in_place(&subkey, &sub_nonce, aad, buf, tag);
    subkey.zeroize();
    sub_nonce.zeroize();
    res
}

/// Verifies `tag` over `aad || ct` without copying `ct`, then decrypts `ct` directly into
/// `out_body` and the trailing 16 bytes into `out_tail` (XChaCha20-Poly1305).
/// Leaves `out_body` and `out_tail` untouched on authentication failure.
pub fn open_split(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8; 16],
    out_body: &mut [u8],
    out_tail: &mut [u8; 16],
) -> Result<(), AeadError> {
    if out_body.len().checked_add(16) != Some(ct.len()) {
        return Err(AeadError::BufferTooSmall);
    }
    check_chacha_pt_len(ct.len());
    let (mut subkey, mut sub_nonce) = xchacha20_subkey_and_nonce(key, nonce);
    let mut expected = poly1305_aead_tag(&subkey, &sub_nonce, aad, ct);
    let valid = ct_eq_slice(&expected, tag);
    expected.zeroize();
    if !valid {
        subkey.zeroize();
        sub_nonce.zeroize();
        return Err(AeadError::AuthFailed);
    }

    let body_len = out_body.len();
    let aligned = body_len & !63;
    if aligned > 0 {
        out_body[..aligned].copy_from_slice(&ct[..aligned]);
        chacha20_xor(&subkey, &sub_nonce, 1, &mut out_body[..aligned]);
    }
    let rem_body = body_len - aligned;
    let tail_total = rem_body + 16;
    let tail_ctr = 1u32.wrapping_add((aligned / 64) as u32);
    let mut tail_buf = [0u8; 80];
    tail_buf[..tail_total].copy_from_slice(&ct[aligned..]);
    chacha20_xor(&subkey, &sub_nonce, tail_ctr, &mut tail_buf[..tail_total]);
    out_body[aligned..].copy_from_slice(&tail_buf[..rem_body]);
    out_tail.copy_from_slice(&tail_buf[rem_body..tail_total]);

    tail_buf.zeroize();
    subkey.zeroize();
    sub_nonce.zeroize();
    Ok(())
}
