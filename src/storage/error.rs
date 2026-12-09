//! Error types for the zero-dependency WAL storage and config generator.

use std::fmt;
use std::io;

/// Unified error type returned by WAL, store, and external core operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// Underlying filesystem or OS I/O error.
    Io(io::ErrorKind, String),
    /// Record header magic did not match the expected WAL magic constant.
    BadMagic(u32),
    /// Fast CRC32C checksum verification failed.
    CrcMismatch { expected: u32, actual: u32 },
    /// Cryptographic truncated BLAKE3-128 integrity tag mismatch.
    HashMismatch { seq: u64 },
    /// Trailing bytes were insufficient for a complete record (torn write).
    TruncatedRecord,
    /// Structural corruption detected in a decoded WAL record.
    CorruptRecord { seq: u64, reason: &'static str },
    /// Binary codec or configuration format validation failure.
    InvalidFormat(&'static str),
    /// Requested entity (profile, subscription, or rule) was not found.
    NotFound(String),
    /// Security invariant violated (e.g., disallowed path or hash mismatch).
    SecurityViolation(String),
    /// External core process lifecycle or supervision failure.
    ProcessError(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind, msg) => write!(f, "storage I/O error ({kind:?}): {msg}"),
            Self::BadMagic(magic) => write!(f, "invalid WAL record magic: 0x{magic:08X}"),
            Self::CrcMismatch { expected, actual } => write!(
                f,
                "WAL CRC32C mismatch: expected 0x{expected:08X}, got 0x{actual:08X}"
            ),
            Self::HashMismatch { seq } => {
                write!(f, "WAL BLAKE3-128 tag mismatch at record seq {seq}")
            }
            Self::TruncatedRecord => write!(f, "truncated WAL record (torn write)"),
            Self::CorruptRecord { seq, reason } => {
                write!(f, "corrupt WAL record seq {seq}: {reason}")
            }
            Self::InvalidFormat(msg) => write!(f, "invalid storage format: {msg}"),
            Self::NotFound(id) => write!(f, "storage entry not found: {id}"),
            Self::SecurityViolation(msg) => write!(f, "storage security violation: {msg}"),
            Self::ProcessError(msg) => write!(f, "external core process error: {msg}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<io::Error> for StorageError {
    fn from(err: io::Error) -> Self {
        Self::Io(err.kind(), err.to_string())
    }
}
