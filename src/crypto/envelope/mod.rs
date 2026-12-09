//! Cascaded AEAD envelope (XChaCha20-Poly1305 + AES-256-GCM) with hybrid key derivation.
//!
//! Combines:
//! - Dual-PRF hybrid key combiner (`KMAC256` XOR `BLAKE3-KDF`) over X25519 + ML-KEM-1024 + PSK.
//! - Dual-family cascaded AEAD (inner AES-256-GCM + outer XChaCha20-Poly1305).
//! - O(1) branchless 64-bit sliding anti-replay window and forward-secret epoch ratcheting.
//! - Constant-size bucketed traffic padding and microsecond timing jitter.

pub mod cascade;
pub mod combiner;
pub mod padding;
pub mod ratchet;

#[cfg(test)]
mod tests;

pub use cascade::{WireHeader, CASCADE_OVERHEAD, FLAG_MORE_FRAGMENTS, FLAG_PADDED, FLAG_REKEY};
pub use combiner::{
    combine_hybrid_secrets, derive_session_pair, DirectionalKeys, MasterSecret, Role, Transcript,
};
pub use padding::{
    compress_and_pad, compute_jitter_us, pad_payload, select_bucket, unpad_and_decompress,
    unpad_payload, JitterConfig, JitterGenerator, BUCKETS, MAX_BUCKET_PAYLOAD,
};
pub use ratchet::{should_rekey, RatchetChannel, ReplayWindow, MAX_PACKETS_PER_EPOCH, MAX_SECS_PER_EPOCH};

use core::fmt;

/// Unified error type for all envelope framing, AEAD, replay, and ratcheting operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Outer XChaCha20-Poly1305 authentication tag failed (fail-fast rejection).
    OuterAuthFailed,
    /// Inner AES-256-GCM authentication tag failed.
    InnerAuthFailed,
    /// Wire header is malformed, truncated, or carries an unsupported protocol version.
    InvalidHeader,
    /// Provided output buffer is too small or input frame is truncated.
    BufferTooSmall,
    /// Plaintext exceeds maximum supported frame or bucket payload capacity.
    PayloadTooLarge,
    /// Packet sequence counter reached monotonic limit; rekey is mandatory.
    SequenceExhausted,
    /// Frame epoch does not match active channel epoch.
    EpochMismatch,
    /// Packet sequence was already seen or fell behind the 64-packet sliding window.
    ReplayDetected,
    /// Constant-time bucketed padding validation failed.
    InvalidPadding,
    /// Underlying cryptographic primitive returned an error.
    CryptoFailure,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::OuterAuthFailed => "outer XChaCha20-Poly1305 authentication failed",
            Self::InnerAuthFailed => "inner AES-256-GCM authentication failed",
            Self::InvalidHeader => "invalid or unsupported wire header",
            Self::BufferTooSmall => "buffer too small for envelope operation",
            Self::PayloadTooLarge => "payload exceeds maximum envelope bucket size",
            Self::SequenceExhausted => "sequence counter exhausted; rekey required",
            Self::EpochMismatch => "frame epoch does not match active channel epoch",
            Self::ReplayDetected => "replayed or out-of-window packet sequence",
            Self::InvalidPadding => "invalid constant-size bucket padding",
            Self::CryptoFailure => "underlying cryptographic primitive error",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for EnvelopeError {}
