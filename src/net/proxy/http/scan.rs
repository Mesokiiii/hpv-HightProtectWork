//! Fast zero-copy byte scanners and strict RFC 9110 header validators for HTTP/1.x.

use crate::net::proxy::error::ProxyError;

/// Scans `buf` for `\r\n\r\n` using a 4-byte skip rule and returns the offset
/// immediately following the header terminator.
#[inline]
pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    let needle = u32::from_ne_bytes(*b"\r\n\r\n");
    let limit = buf.len() - 3;
    let mut i = 0;
    while i < limit {
        let last = buf[i + 3];
        if last != b'\r' && last != b'\n' {
            i += 4;
            continue;
        }
        if u32::from_ne_bytes([buf[i], buf[i + 1], buf[i + 2], last]) == needle {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

/// Scans HTTP header lines for a case-insensitive `Host:` header value.
pub fn find_host_header(mut headers: &[u8]) -> Option<&[u8]> {
    while !headers.is_empty() {
        let (line, next) = match find_crlf(headers) {
            Some(pos) => (&headers[..pos], &headers[pos + 2..]),
            None => (headers, &b""[..]),
        };
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = split_byte(line, b':') {
            if name.eq_ignore_ascii_case(b"host") {
                return Some(val.trim_ascii());
            }
        }
        headers = next;
    }
    None
}

/// RFC 9110 §5.6.2 `tchar` check for HTTP method and header field names.
#[inline]
pub(crate) fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-'
                | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

/// Returns `true` iff `tok` is non-empty and consists strictly of RFC 9110 `tchar` bytes.
#[inline]
pub(crate) fn is_valid_token(tok: &[u8]) -> bool {
    !tok.is_empty() && tok.iter().all(|&b| is_tchar(b))
}

/// Rejects bare `\r` or bare `\n` anywhere inside an HTTP request head.
#[inline]
pub(crate) fn validate_crlf_strict(buf: &[u8]) -> bool {
    let mut i = 0usize;
    while i < buf.len() {
        match buf[i] {
            b'\r' => {
                if i + 1 >= buf.len() || buf[i + 1] != b'\n' { return false; }
                i += 2;
            }
            b'\n' => return false,
            _ => i += 1,
        }
    }
    true
}

/// Validates HTTP headers against `obs-fold`, bad names, dup `Host:`, and `CL`/`TE`.
pub(crate) fn scan_headers_strict(mut headers: &[u8]) -> Result<Option<&[u8]>, ProxyError> {
    let mut host: Option<&[u8]> = None;
    let mut content_len: Option<u64> = None;
    let mut has_te = false;
    while !headers.is_empty() {
        let (line, next) = match find_crlf(headers) {
            Some(pos) => (&headers[..pos], &headers[pos + 2..]),
            None => (headers, &b""[..]),
        };
        if line.is_empty() { break; }
        if line[0] == b' ' || line[0] == b'\t' { return Err(ProxyError::MalformedRequest); }
        let (name, val) = split_byte(line, b':').ok_or(ProxyError::MalformedRequest)?;
        if !is_valid_token(name) { return Err(ProxyError::MalformedRequest); }
        let trimmed = val.trim_ascii();
        if name.eq_ignore_ascii_case(b"host") {
            if host.is_some() { return Err(ProxyError::MalformedRequest); }
            host = Some(trimmed);
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let parsed = parse_content_length(trimmed)?;
            if content_len.map_or(false, |prev| prev != parsed) {
                return Err(ProxyError::MalformedRequest);
            }
            content_len = Some(parsed);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            has_te = true;
        }
        headers = next;
    }
    if content_len.is_some() && has_te { return Err(ProxyError::MalformedRequest); }
    Ok(host)
}

#[inline]
fn parse_content_length(val: &[u8]) -> Result<u64, ProxyError> {
    if val.is_empty() || !val.iter().all(|b| b.is_ascii_digit()) {
        return Err(ProxyError::MalformedRequest);
    }
    let s = core::str::from_utf8(val).map_err(|_| ProxyError::MalformedRequest)?;
    s.parse::<u64>().map_err(|_| ProxyError::MalformedRequest)
}

/// Returns the byte index of the first `\r\n` sequence in `buf`.
#[inline]
pub fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Splits `buf` at the first occurrence of `delim` without including `delim`.
#[inline]
pub fn split_byte(buf: &[u8], delim: u8) -> Option<(&[u8], &[u8])> {
    let idx = buf.iter().position(|&b| b == delim)?;
    Some((&buf[..idx], &buf[idx + 1..]))
}
