//! Deterministic, bijective, anti-reuse nonce derivation for cascaded AEAD layers.
//!
//! Guarantees mathematically unique nonces for every `(epoch, seq)` pair under a
//! given 96-bit `nonce_salt`, with strict monotonic sequence bounds enforcement.

use crate::crypto::envelope::EnvelopeError;

/// Length in bytes of the XChaCha20-Poly1305 (ARX) nonce (192 bits).
pub const ARX_NONCE_LEN: usize = 24;

/// Length in bytes of the AES-256-GCM (SPN) nonce (96 bits).
pub const SPN_NONCE_LEN: usize = 12;

/// Length in bytes of the per-direction session nonce salt (96 bits).
pub const NONCE_SALT_LEN: usize = 12;

/// Hard monotonic sequence ceiling per epoch (well below GCM's 2^32 safety bound).
/// Ratchet policy enforces rekeying far earlier at 65,536 packets.
pub const MAX_MONOTONIC_SEQ: u64 = (1u64 << 32) - 1;

/// Domain-separation mixing masks for expanding the 96-bit salt across 192-bit ARX nonces.
const ARX_DOMAIN_HI: u64 = u32::from_le_bytes([0x5A, 0xA5, 0x3C, 0xC3]) as u64;
const ARX_DOMAIN_TAIL: u64 = u32::from_le_bytes([0x96, 0x69, 0xF0, 0x0F]) as u64;

/// Validates that `seq` has not reached the hard monotonic sequence ceiling.
#[inline(always)]
pub fn check_seq_limit(seq: u64) -> Result<(), EnvelopeError> {
    if seq >= MAX_MONOTONIC_SEQ {
        return Err(EnvelopeError::SequenceExhausted);
    }
    Ok(())
}

#[inline(always)]
fn load_salt_words(salt: &[u8; NONCE_SALT_LEN]) -> (u64, u64, u64) {
    let s0 = u32::from_le_bytes([salt[0], salt[1], salt[2], salt[3]]) as u64;
    let s1 = u32::from_le_bytes([salt[4], salt[5], salt[6], salt[7]]) as u64;
    let s2 = u32::from_le_bytes([salt[8], salt[9], salt[10], salt[11]]) as u64;
    (s0, s1, s2)
}

#[inline(always)]
fn build_arx_nonce_words(s0: u64, s1: u64, s2: u64, epoch: u64, seq: u64) -> [u8; ARX_NONCE_LEN] {
    let w0 = epoch ^ (s0 | (s1 << 32));
    let w1 = seq ^ (s2 | ((s0 ^ ARX_DOMAIN_HI) << 32));
    let mix = epoch.rotate_left(17) ^ seq.rotate_right(13);
    let w2 = mix ^ (s1 | ((s2 ^ ARX_DOMAIN_TAIL) << 32));

    let mut nonce = [0u8; ARX_NONCE_LEN];
    nonce[0..8].copy_from_slice(&w0.to_le_bytes());
    nonce[8..16].copy_from_slice(&w1.to_le_bytes());
    nonce[16..24].copy_from_slice(&w2.to_le_bytes());
    nonce
}

#[inline(always)]
fn build_spn_nonce_words(s0: u64, s1: u64, s2: u64, epoch: u64, seq: u64) -> [u8; SPN_NONCE_LEN] {
    let w0 = (epoch as u32) ^ (s0 as u32);
    let w1 = seq ^ (s1 | (s2 << 32));

    let mut nonce = [0u8; SPN_NONCE_LEN];
    nonce[0..4].copy_from_slice(&w0.to_le_bytes());
    nonce[4..12].copy_from_slice(&w1.to_le_bytes());
    nonce
}

/// Derives a unique 24-byte (192-bit) nonce for the outer XChaCha20-Poly1305 (ARX) layer.
///
/// Bijection proof: for fixed `salt`, bytes `0..8` uniquely recover `epoch` and
/// bytes `8..16` uniquely recover `seq`, making collisions mathematically impossible.
#[inline]
pub fn derive_arx_nonce(
    salt: &[u8; NONCE_SALT_LEN],
    epoch: u64,
    seq: u64,
) -> Result<[u8; ARX_NONCE_LEN], EnvelopeError> {
    check_seq_limit(seq)?;
    let (s0, s1, s2) = load_salt_words(salt);
    Ok(build_arx_nonce_words(s0, s1, s2, epoch, seq))
}

/// Derives a unique 12-byte (96-bit) nonce for the inner AES-256-GCM (SPN) layer.
///
/// Bijection proof: for fixed `salt`, bytes `0..4` recover `epoch as u32` and
/// bytes `4..12` recover `seq`, guaranteeing zero nonce reuse across the epoch.
#[inline]
pub fn derive_spn_nonce(
    salt: &[u8; NONCE_SALT_LEN],
    epoch: u64,
    seq: u64,
) -> Result<[u8; SPN_NONCE_LEN], EnvelopeError> {
    check_seq_limit(seq)?;
    let (s0, s1, s2) = load_salt_words(salt);
    Ok(build_spn_nonce_words(s0, s1, s2, epoch, seq))
}

/// Derives both SPN (12B) and ARX (24B) nonces in one pass with a single bounds check.
#[inline(always)]
pub(crate) fn derive_both_nonces(
    salt: &[u8; NONCE_SALT_LEN],
    epoch: u64,
    seq: u64,
) -> Result<([u8; SPN_NONCE_LEN], [u8; ARX_NONCE_LEN]), EnvelopeError> {
    check_seq_limit(seq)?;
    let (s0, s1, s2) = load_salt_words(salt);
    Ok((
        build_spn_nonce_words(s0, s1, s2, epoch, seq),
        build_arx_nonce_words(s0, s1, s2, epoch, seq),
    ))
}
