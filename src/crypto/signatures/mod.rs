//! Hybrid Classical (Ed25519) + Post-Quantum Hash-Based (WOTS+/Merkle SHAKE256) Signatures.

pub mod ed25519;
pub mod hashbased;
pub mod hybrid;

#[cfg(test)]
mod tests;

use core::fmt;

pub use hybrid::{
    verify, HybridSignature, HybridSigningKey, HybridVerifyingKey, HYBRID_PK_LEN, HYBRID_SIG_LEN,
};

/// Errors produced by signature serialization, leaf allocation, or verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigError {
    InvalidPublicKey,
    InvalidSignature,
    InvalidEncoding,
    LeafIndexOutOfRange,
    LeafAlreadyUsed,
    LeavesExhausted,
    VerificationFailed,
}

impl fmt::Display for SigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => f.write_str("invalid signature public key"),
            Self::InvalidSignature => f.write_str("invalid signature payload"),
            Self::InvalidEncoding => f.write_str("invalid signature or key byte length"),
            Self::LeafIndexOutOfRange => f.write_str("PQ Merkle leaf index out of range"),
            Self::LeafAlreadyUsed => f.write_str("PQ Merkle one-time leaf already used"),
            Self::LeavesExhausted => f.write_str("all PQ Merkle one-time leaves exhausted"),
            Self::VerificationFailed => f.write_str("hybrid signature verification failed"),
        }
    }
}

impl std::error::Error for SigError {}
