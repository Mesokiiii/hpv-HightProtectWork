//! Error definitions for the post-quantum signed auto-updater subsystem.

use core::fmt;
use std::io;

use crate::updater::manifest::format::SemVer;

/// Failure modes for manifest verification, asset validation, staging, and rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    /// Manifest exceeded bounds or failed canonical binary parsing.
    InvalidManifest(&'static str),
    /// Semantic version or upstream release tag string is malformed.
    InvalidVersion(&'static str),
    /// Candidate version is not strictly newer than the installed version.
    DowngradeRejected { current: SemVer, candidate: SemVer },
    /// Installed version is below the manifest's minimum upgrade floor.
    BelowMinVersion { current: SemVer, min_required: SemVer },
    /// Hybrid classical (Ed25519) + post-quantum (WOTS+/Merkle) signature failed.
    InvalidSignature,
    /// Asset length differed from the signed manifest's expected size.
    SizeMismatch { expected: u64, actual: u64 },
    /// Asset failed constant-time dual-hash verification (SHA3-512 and/or BLAKE3).
    HashMismatch { sha3_ok: bool, blake3_ok: bool },
    /// Asset metadata is malformed (path traversal, bad URL, or zero digest).
    InvalidAsset(&'static str),
    /// Download URL violates the strict HTTPS official upstream allowlist.
    DisallowedUrl(&'static str),
    /// Requested asset name was not found in the signed manifest.
    AssetNotFound,
    /// Executable integrity or Authenticode verification failed.
    AuthenticodeFailed(&'static str),
    /// No `.prev` backup exists to restore during rollback.
    NoBackupAvailable,
    /// Filesystem I/O failure during staging, disk re-verification, or swap.
    Io(io::ErrorKind),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidManifest(msg) => write!(f, "invalid manifest: {msg}"),
            Self::InvalidVersion(msg) => write!(f, "invalid version: {msg}"),
            Self::DowngradeRejected { current, candidate } => {
                write!(f, "downgrade rejected: candidate {candidate} <= current {current}")
            }
            Self::BelowMinVersion { current, min_required } => {
                write!(f, "current version {current} below minimum {min_required}")
            }
            Self::InvalidSignature => write!(f, "hybrid PQ+Ed25519 signature verification failed"),
            Self::SizeMismatch { expected, actual } => {
                write!(f, "asset size mismatch: expected {expected} bytes, got {actual}")
            }
            Self::HashMismatch { sha3_ok, blake3_ok } => {
                write!(f, "asset dual-hash mismatch (sha3_512_ok={sha3_ok}, blake3_ok={blake3_ok})")
            }
            Self::InvalidAsset(msg) => write!(f, "invalid release asset: {msg}"),
            Self::DisallowedUrl(msg) => write!(f, "disallowed download URL: {msg}"),
            Self::AssetNotFound => write!(f, "requested asset not found in manifest"),
            Self::AuthenticodeFailed(msg) => write!(f, "authenticode verification failed: {msg}"),
            Self::NoBackupAvailable => write!(f, "no .prev backup file available for rollback"),
            Self::Io(kind) => write!(f, "updater I/O error: {kind:?}"),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<io::Error> for UpdateError {
    #[inline]
    fn from(err: io::Error) -> Self {
        Self::Io(err.kind())
    }
}
