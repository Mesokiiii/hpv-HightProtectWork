//! Pure-Rust HTTP/1.1 response header/body splitter and chunked transfer decoder.

use crate::lowlevel::bits::find_byte_swar;
use crate::protocol::error::ProtocolError;
use crate::protocol::sub::headers::SubscriptionMeta;
use crate::protocol::uri::ascii_eq_ignore_case;

/// Parsed HTTP/1.1 subscription response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseParts {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub meta: SubscriptionMeta,
    pub body: Vec<u8>,
}

/// Splits raw HTTP/1.1 response bytes into status code, headers, `SubscriptionMeta`,
/// and decoded body (transparently decoding `Transfer-Encoding: chunked`).
pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponseParts, ProtocolError> {
    let (head_bytes, body_bytes) = split_header_body(raw)?;
    let head_str =
        core::str::from_utf8(head_bytes).map_err(|_| ProtocolError::InvalidHttp("non-UTF8 head"))?;

    let mut lines = head_str.split('\n');
    let status_line = lines
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ProtocolError::InvalidHttp("missing status line"))?;
    let status_code = parse_status_code(status_line)?;

    let mut headers = Vec::new();
    let mut meta = SubscriptionMeta::default();
    let mut is_chunked = false;

    for raw_line in lines {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(colon) = line.find(':') else {
            continue;
        };
        let key = line[..colon].trim();
        let val = line[colon + 1..].trim();
        if ascii_eq_ignore_case(key, "transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
        meta.apply_header(key, val);
        headers.push((key.to_owned(), val.to_owned()));
    }

    let body = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };

    Ok(HttpResponseParts {
        status_code,
        headers,
        meta,
        body,
    })
}

fn split_header_body(raw: &[u8]) -> Result<(&[u8], &[u8]), ProtocolError> {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Ok((&raw[..pos], &raw[pos + 4..]));
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return Ok((&raw[..pos], &raw[pos + 2..]));
    }
    Err(ProtocolError::InvalidHttp("missing header/body separator"))
}

fn parse_status_code(status_line: &str) -> Result<u16, ProtocolError> {
    let mut parts = status_line.split_ascii_whitespace();
    let proto = parts
        .next()
        .ok_or(ProtocolError::InvalidHttp("empty status line"))?;
    if !proto.starts_with("HTTP/") {
        return Err(ProtocolError::InvalidHttp("invalid HTTP version prefix"));
    }
    let code_str = parts
        .next()
        .ok_or(ProtocolError::InvalidHttp("missing HTTP status code"))?;
    code_str
        .parse::<u16>()
        .map_err(|_| ProtocolError::InvalidHttp("non-numeric status code"))
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;

    while pos < raw.len() {
        let Some(rel_nl) = find_byte_swar(&raw[pos..], b'\n') else {
            return Err(ProtocolError::InvalidHttp("truncated chunk header"));
        };
        let line_bytes = &raw[pos..pos + rel_nl];
        let line_str = core::str::from_utf8(line_bytes)
            .map_err(|_| ProtocolError::InvalidHttp("invalid chunk size"))?
            .trim();
        let hex_part = line_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ProtocolError::InvalidHttp("invalid hex chunk size"))?;
        pos += rel_nl + 1;

        if chunk_len == 0 {
            return Ok(out);
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or(ProtocolError::InvalidHttp("chunk size overflow"))?;
        if end > raw.len() {
            return Err(ProtocolError::InvalidHttp("truncated chunk payload"));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw.get(pos) == Some(&b'\r') {
            pos += 1;
        }
        if raw.get(pos) == Some(&b'\n') {
            pos += 1;
        }
    }
    Ok(out)
}
