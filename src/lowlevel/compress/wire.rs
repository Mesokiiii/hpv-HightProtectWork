//! Zero-expansion framed wire helpers with strict decompression-bomb bounds.

use crate::lowlevel::bits::endian::{load_u32_le, store_u32_le};
use crate::lowlevel::compress::{compress_block, decompress_block, CompressError, MIN_COMPRESS_LEN};

/// Size of the `orig_len: u32 LE` prefix prepended to compressed wire frames.
pub const FRAME_HDR_LEN: usize = 4;

/// Attempts lossless framed compression of `src` into `out` (`out.len() >= src.len()`).
///
/// Compressed wire layout: `[orig_len: u32 LE][lz4_block]`.
/// Returns `Ok((true, 4 + comp_len))` ONLY when `4 + comp_len < src.len()` (strictly smaller).
/// Otherwise copies raw `src` into `out[..src.len()]` and returns `Ok((false, src.len()))`,
/// guaranteeing zero expansion on incompressible or encrypted data.
pub fn compress_if_beneficial(src: &[u8], out: &mut [u8]) -> Result<(bool, usize), CompressError> {
    let src_len = src.len();
    if out.len() < src_len {
        return Err(CompressError::OutputTooSmall);
    }
    if src_len >= MIN_COMPRESS_LEN && src_len <= u32::MAX as usize {
        // Cap scratch slice to `src_len - 1` so expansion aborts early inside `compress_block`.
        if let Ok(comp_len) = compress_block(src, &mut out[FRAME_HDR_LEN..src_len - 1]) {
            let total = FRAME_HDR_LEN + comp_len;
            if total < src_len {
                store_u32_le(&mut out[..FRAME_HDR_LEN], src_len as u32);
                return Ok((true, total));
            }
        }
    }
    out[..src_len].copy_from_slice(src);
    Ok((false, src_len))
}

/// Decodes a framed buffer from [`compress_if_beneficial`] into caller-provided `out`.
///
/// Enforces `orig_len <= out.len()` (`ExpansionLimitExceeded`) and exact decoded length match.
pub fn decompress_framed_into(
    is_compressed: bool,
    src: &[u8],
    out: &mut [u8],
) -> Result<usize, CompressError> {
    if !is_compressed {
        if src.len() > out.len() {
            return Err(CompressError::ExpansionLimitExceeded);
        }
        out[..src.len()].copy_from_slice(src);
        return Ok(src.len());
    }
    if src.len() < FRAME_HDR_LEN {
        return Err(CompressError::CorruptStream);
    }
    let orig_len = load_u32_le(src) as usize;
    if orig_len > out.len() {
        return Err(CompressError::ExpansionLimitExceeded);
    }
    let written = decompress_block(&src[FRAME_HDR_LEN..], &mut out[..orig_len]).map_err(|e| {
        match e {
            CompressError::OutputTooSmall => CompressError::CorruptStream,
            other => other,
        }
    })?;
    if written != orig_len {
        return Err(CompressError::CorruptStream);
    }
    Ok(written)
}

/// Decodes a framed buffer from [`compress_if_beneficial`] into a newly allocated `Vec<u8>`.
///
/// Strictly caps allocation and output to `max_out` bytes (`ExpansionLimitExceeded`) BEFORE
/// allocating memory, providing complete immunity against decompression bombs.
pub fn decompress_framed(
    is_compressed: bool,
    src: &[u8],
    max_out: usize,
) -> Result<Vec<u8>, CompressError> {
    if !is_compressed {
        if src.len() > max_out {
            return Err(CompressError::ExpansionLimitExceeded);
        }
        return Ok(src.to_vec());
    }
    if src.len() < FRAME_HDR_LEN {
        return Err(CompressError::CorruptStream);
    }
    let orig_len = load_u32_le(src) as usize;
    if orig_len > max_out {
        return Err(CompressError::ExpansionLimitExceeded);
    }
    let mut out = vec![0u8; orig_len];
    let written = decompress_block(&src[FRAME_HDR_LEN..], &mut out).map_err(|e| match e {
        CompressError::OutputTooSmall => CompressError::CorruptStream,
        other => other,
    })?;
    if written != orig_len {
        return Err(CompressError::CorruptStream);
    }
    Ok(out)
}
