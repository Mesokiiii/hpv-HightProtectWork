//! Dual mathematically independent 256-bit AEAD families (ARX + SPN).
//!
//! Provides constant-time, zero-dependency implementations of:
//! - [`chacha`]: ARX family (ChaCha20, HChaCha20, XChaCha20, Poly1305, XChaCha20-Poly1305).
//! - [`aes`]: SPN family (bitsliced constant-time AES-256, constant-time GHASH, AES-256-GCM).

use core::fmt;

pub mod aes;
pub mod chacha;

#[cfg(test)]
mod tests;

/// Errors returned by symmetric AEAD verification and sealing operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadError {
    /// Authentication tag verification failed; output buffer has been zeroized.
    AuthFailed,
    /// Provided output or scratch buffer is too small for the operation.
    BufferTooSmall,
    /// Provided nonce has an invalid length or format.
    InvalidNonce,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthFailed => f.write_str("AEAD authentication tag verification failed"),
            Self::BufferTooSmall => f.write_str("AEAD buffer too small"),
            Self::InvalidNonce => f.write_str("AEAD invalid nonce"),
        }
    }
}

impl std::error::Error for AeadError {}
