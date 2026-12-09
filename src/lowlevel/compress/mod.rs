//! Lossless SWAR-accelerated LZ4-compatible block compression engine.
//!
//! Provides zero-allocation stack-table encoding (`[u16; 4096]` = 8 KiB L1d),
//! 64-bit SWAR match extension, bounds-checked fast decoding, and zero-expansion
//! framed wire helpers with strict decompression-bomb limits.

use core::fmt;

pub mod lz4_dec;
pub mod lz4_enc;
pub mod wire;

#[cfg(test)]
mod tests;

pub use lz4_dec::decompress_block;
pub use lz4_enc::compress_block;
pub use wire::{compress_if_beneficial, decompress_framed, decompress_framed_into, FRAME_HDR_LEN};

/// Minimum input length (bytes) at which LZ4 match search is attempted.
pub const MIN_COMPRESS_LEN: usize = 13;

/// Errors returned by lossless block and framed compression routines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressError {
    /// Destination buffer was too small to hold the encoded or decoded output.
    OutputTooSmall,
    /// Input stream violated LZ4 block framing, offset, or length invariants.
    CorruptStream,
    /// Declared or decoded output length exceeded the caller's safety cap.
    ExpansionLimitExceeded,
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputTooSmall => write!(f, "compression output buffer too small"),
            Self::CorruptStream => write!(f, "corrupt LZ4 compressed stream"),
            Self::ExpansionLimitExceeded => write!(f, "decompression exceeded expansion limit"),
        }
    }
}

impl std::error::Error for CompressError {}

/// Worst-case encoded byte length of a raw LZ4 block for `src_len` input bytes.
#[inline]
pub const fn max_compressed_len(src_len: usize) -> usize {
    src_len.saturating_add(src_len / 255).saturating_add(16)
}
