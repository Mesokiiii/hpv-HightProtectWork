//! Pure-Rust HTTP/1.1 response header/body splitter and strict framing validator.

use crate::protocol::error::ProtocolError;
use crate::protocol::sub::headers::SubscriptionMeta;
use crate::protocol::sub::http_chunked::decode_chunked_body;
use crate::protocol::uri::ascii_eq_ignore_case;

/// Parsed HTTP/1.1 subscription response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseParts {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub meta: SubscriptionMeta,
    pub body: Vec<u8>,
}

/// Splits raw HTTP/1.1 response bytes (skipping `1xx` interim blocks) into status code,
/// headers, `SubscriptionMeta`, and decoded body with strict framing checks.
pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponseParts, ProtocolError> {
    let mut rest = raw;
    loop {
        let (head_bytes, body_bytes) = split_header_body(rest)?;
        let head_str = core::str::from_utf8(head_bytes)
            .map_err(|_| ProtocolError::InvalidHttp("non-UTF8 head"))?;

        let mut lines = head_str.split('\n');
        let status_line = lines
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(ProtocolError::InvalidHttp("missing status line"))?;
        let status_code = parse_status_code(status_line)?;
        if (100..200).contains(&status_code) {
            rest = body_bytes;
            continue;
        }

        let (headers, meta, is_chunked, content_length) = parse_headers(lines)?;
        let body = if is_chunked {
            decode_chunked_body(body_bytes)?
        } else if let Some(cl) = content_length {
            if body_bytes.len() < cl {
                return Err(ProtocolError::InvalidHttp("truncated HTTP body"));
            }
            body_bytes[..cl].to_vec()
        } else {
            body_bytes.to_vec()
        };

        return Ok(HttpResponseParts { status_code, headers, meta, body });
    }
}

type ParsedHeaders = (Vec<(String, String)>, SubscriptionMeta, bool, Option<usize>);

fn parse_headers<'a>(lines: impl Iterator<Item = &'a str>) -> Result<ParsedHeaders, ProtocolError> {
    let mut headers = Vec::new();
    let mut meta = SubscriptionMeta::default();
    let mut is_chunked = false;
    let mut has_te = false;
    let mut content_length: Option<usize> = None;

    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let Some(colon) = line.find(':') else {
            continue;
        };
        let key = line[..colon].trim();
        let val = line[colon + 1..].trim();
        if ascii_eq_ignore_case(key, "transfer-encoding") {
            let tokens: Vec<&str> = val.split(',').map(str::trim).filter(|t| !t.is_empty()).collect();
            if has_te || tokens.len() != 1 || !ascii_eq_ignore_case(tokens[0], "chunked") {
                return Err(ProtocolError::InvalidHttp("unsupported Transfer-Encoding"));
            }
            has_te = true;
            is_chunked = true;
        } else if ascii_eq_ignore_case(key, "content-length") {
            let cl = parse_strict_usize(val)?;
            if let Some(prev) = content_length {
                if prev != cl {
                    return Err(ProtocolError::InvalidHttp("conflicting Content-Length headers"));
                }
            }
            content_length = Some(cl);
        }
        meta.apply_header(key, val);
        headers.push((key.to_owned(), val.to_owned()));
    }
    if has_te && content_length.is_some() {
        return Err(ProtocolError::InvalidHttp("conflicting Transfer-Encoding and Content-Length"));
    }
    Ok((headers, meta, is_chunked, content_length))
}

fn split_header_body(raw: &[u8]) -> Result<(&[u8], &[u8]), ProtocolError> {
    let crlf = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| (i, 4));
    let lf = raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
    let (pos, len) = match (crlf, lf) {
        (Some(a), Some(b)) if a.0 <= b.0 => a,
        (Some(_), Some(b)) => b,
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => return Err(ProtocolError::InvalidHttp("missing header/body separator")),
    };
    Ok((&raw[..pos], &raw[pos + len..]))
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
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::InvalidHttp("invalid HTTP status code"));
    }
    let code = code_str
        .parse::<u16>()
        .map_err(|_| ProtocolError::InvalidHttp("non-numeric status code"))?;
    if !(100..=599).contains(&code) {
        return Err(ProtocolError::InvalidHttp("HTTP status code out of range"));
    }
    Ok(code)
}

#[inline]
fn parse_strict_usize(val: &str) -> Result<usize, ProtocolError> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::InvalidHttp("invalid Content-Length"));
    }
    val.parse::<usize>()
        .map_err(|_| ProtocolError::InvalidHttp("Content-Length overflow"))
}
