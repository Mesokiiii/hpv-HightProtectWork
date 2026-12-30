//! Strict length-prefixed binary wire framing (`[u32 BE len][payload]`).
//!
//! Enforces `1 <= len <= 1 MiB` before allocating any receive buffer,
//! preventing zero-length frame confusion and unbounded allocation DoS.

use std::io::{Read, Write};

use crate::ipc::IpcError;

/// Strict maximum payload size in bytes (1 MiB).
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// Header size in bytes (`u32` big-endian length prefix).
pub const FRAME_HEADER_LEN: usize = 4;

/// Receive buffer growth step (64 KiB) to avoid allocating 1 MiB upfront before bytes arrive.
const READ_CHUNK_LEN: usize = 64 * 1024;

/// Encodes `payload` into a length-prefixed frame `[u32 BE len][payload]`.
///
/// Rejects empty payloads and payloads exceeding [`MAX_FRAME_LEN`].
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, IpcError> {
    let len = payload.len();
    validate_frame_len(len)?;

    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + len);
    out.extend_from_slice(&(len as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a single length-prefixed frame from an in-memory byte slice,
/// returning `(payload_slice, remaining_bytes)`.
pub fn decode_frame(buf: &[u8]) -> Result<(&[u8], &[u8]), IpcError> {
    if buf.len() < FRAME_HEADER_LEN {
        return Err(IpcError::UnexpectedEof);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    validate_frame_len(len)?;

    let end = FRAME_HEADER_LEN
        .checked_add(len)
        .ok_or(IpcError::FrameTooLarge {
            len,
            max: MAX_FRAME_LEN,
        })?;
    if buf.len() < end {
        return Err(IpcError::UnexpectedEof);
    }
    Ok((&buf[FRAME_HEADER_LEN..end], &buf[end..]))
}

/// Reads one length-prefixed frame from `reader`.
///
/// Validates `1 <= len <= MAX_FRAME_LEN` before allocating the payload buffer.
pub fn read_frame(reader: &mut impl Read) -> Result<Vec<u8>, IpcError> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    read_exact_or_eof(reader, &mut hdr)?;

    let len = u32::from_be_bytes(hdr) as usize;
    validate_frame_len(len)?;

    let mut payload = Vec::with_capacity(len.min(READ_CHUNK_LEN));
    while payload.len() < len {
        let start = payload.len();
        let step = (len - start).min(READ_CHUNK_LEN);
        payload.resize(start + step, 0);
        read_exact_or_eof(reader, &mut payload[start..])?;
    }
    Ok(payload)
}

/// Writes one length-prefixed frame to `writer` and flushes it.
///
/// Rejects empty payloads and payloads exceeding [`MAX_FRAME_LEN`].
pub fn write_frame(writer: &mut impl Write, payload: &[u8]) -> Result<(), IpcError> {
    let len = payload.len();
    validate_frame_len(len)?;

    let hdr = (len as u32).to_be_bytes();
    writer.write_all(&hdr)?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

#[inline]
fn validate_frame_len(len: usize) -> Result<(), IpcError> {
    if len == 0 {
        return Err(IpcError::FrameEmpty);
    }
    if len > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }
    Ok(())
}

fn read_exact_or_eof(reader: &mut impl Read, mut dst: &mut [u8]) -> Result<(), IpcError> {
    while !dst.is_empty() {
        match reader.read(dst) {
            Ok(0) => return Err(IpcError::UnexpectedEof),
            Ok(n) => dst = &mut dst[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(IpcError::from(e)),
        }
    }
    Ok(())
}
