//! Fast zero-copy byte scanners for HTTP/1.x proxy request headers.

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
