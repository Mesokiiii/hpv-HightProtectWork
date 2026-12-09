//! Post-Quantum Hybrid VPN Tunnel Protocol and Parallel TCPing Prober.
//!
//! Combines X25519 + ML-KEM-1024 + 256-bit PSK via Dual-PRF Hybrid Combiner,
//! KMAC256 transcript confirmation, Cascaded Dual-AEAD with epoch ratcheting,
//! constant-size traffic-analysis padding, binary stream multiplexing, and a
//! pure-Rust parallel TCPing latency prober.

pub mod handshake;
pub mod probe;
pub mod transport;

#[cfg(test)]
mod tests;

use core::fmt;
use std::io;

/// Unified error type for the PQ tunnel handshake, transport, and mux layers.
#[derive(Debug)]
pub enum TunnelError {
    /// Underlying transport I/O error.
    Io(io::Error),
    /// Handshake magic header did not match `"NHPW"`.
    InvalidMagic,
    /// Unsupported wire protocol version.
    UnsupportedVersion(u8),
    /// Wire frame or message length violated strict framing rules.
    InvalidLength { expected: usize, actual: usize },
    /// Transport frame exceeded maximum permitted ciphertext size.
    FrameTooLarge { len: usize, max: usize },
    /// Malformed cryptographic key or ciphertext material.
    InvalidKeyMaterial(&'static str),
    /// X25519 contributory check failed (all-zero shared secret).
    WeakSharedSecret,
    /// Constant-time KMAC256 handshake confirmation failed (wrong PSK or MITM).
    AuthenticationFailed,
    /// Symmetric envelope, padding, or epoch ratchet failure.
    Crypto(&'static str),
    /// CSPRNG or OS entropy source failure.
    Entropy(&'static str),
    /// Invalid stream multiplexer header or payload length.
    InvalidMuxFrame(&'static str),
    /// Remote peer closed the stream cleanly before a complete frame arrived.
    UnexpectedEof,
}

impl fmt::Display for TunnelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "tunnel I/O error: {err}"),
            Self::InvalidMagic => f.write_str("invalid handshake magic (expected NHPW)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported tunnel version: {v}"),
            Self::InvalidLength { expected, actual } => {
                write!(f, "strict length mismatch: expected {expected}, got {actual}")
            }
            Self::FrameTooLarge { len, max } => {
                write!(f, "frame length {len} exceeds maximum {max}")
            }
            Self::InvalidKeyMaterial(msg) => write!(f, "invalid key material: {msg}"),
            Self::WeakSharedSecret => f.write_str("weak X25519 shared secret rejected"),
            Self::AuthenticationFailed => f.write_str("handshake confirmation MAC failed"),
            Self::Crypto(msg) => write!(f, "tunnel crypto error: {msg}"),
            Self::Entropy(msg) => write!(f, "entropy failure: {msg}"),
            Self::InvalidMuxFrame(msg) => write!(f, "invalid mux frame: {msg}"),
            Self::UnexpectedEof => f.write_str("unexpected EOF on tunnel stream"),
        }
    }
}

impl std::error::Error for TunnelError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for TunnelError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::UnexpectedEof
        } else {
            Self::Io(err)
        }
    }
}
