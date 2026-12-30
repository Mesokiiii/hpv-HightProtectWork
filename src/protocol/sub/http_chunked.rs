//! Strict RFC 9112 HTTP/1.1 chunked transfer decoder.

use crate::protocol::error::ProtocolError;

/// Decodes a `Transfer-Encoding: chunked` body strictly:
/// rejects `+`/non-hex sizes, missing CRLF terminators, and missing terminating `0`-chunk.
pub(super) fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;

    loop {
        let Some(rel_crlf) = find_crlf(&raw[pos..]) else {
            return Err(ProtocolError::InvalidHttp("missing CRLF in chunk header"));
        };
        let line_bytes = &raw[pos..pos + rel_crlf];
        let line_str = core::str::from_utf8(line_bytes)
            .map_err(|_| ProtocolError::InvalidHttp("invalid chunk size"))?;
        let hex_part = line_str.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ProtocolError::InvalidHttp("invalid hex chunk size"));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ProtocolError::InvalidHttp("chunk size overflow"))?;
        pos += rel_crlf + 2;

        if chunk_len == 0 {
            return consume_chunk_trailers(raw, pos).map(|()| out);
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or(ProtocolError::InvalidHttp("chunk size overflow"))?;
        if end > raw.len() {
            return Err(ProtocolError::InvalidHttp("truncated chunk data"));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw.get(pos..pos + 2) != Some(b"\r\n") {
            return Err(ProtocolError::InvalidHttp("missing CRLF after chunk"));
        }
        pos += 2;
    }
}

fn consume_chunk_trailers(raw: &[u8], mut pos: usize) -> Result<(), ProtocolError> {
    loop {
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            return Ok(());
        }
        let Some(rel_crlf) = find_crlf(&raw[pos..]) else {
            return Err(ProtocolError::InvalidHttp("missing terminating chunk CRLF"));
        };
        if rel_crlf == 0 {
            return Ok(());
        }
        pos += rel_crlf + 2;
    }
}

#[inline]
fn find_crlf(hay: &[u8]) -> Option<usize> {
    hay.windows(2).position(|w| w == b"\r\n")
}
