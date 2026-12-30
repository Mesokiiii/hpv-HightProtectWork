//! Fast table-driven URL percent-decoder/encoder and zero-alloc SWAR `QueryIter`.

use crate::lowlevel::bits::find_byte_swar;
use crate::protocol::error::ProtocolError;

#[repr(C, align(64))]
struct HexLut([u8; 256]);

const fn make_hex_lut() -> HexLut {
    let mut t = [0xFFu8; 256];
    let mut i = 0u8;
    while i < 10 {
        t[(b'0' + i) as usize] = i;
        i += 1;
    }
    let mut c = 0u8;
    while c < 6 {
        t[(b'a' + c) as usize] = c + 10;
        t[(b'A' + c) as usize] = c + 10;
        c += 1;
    }
    HexLut(t)
}

static HEX_LUT: HexLut = make_hex_lut();
static HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Decodes `%XX` sequences into a UTF-8 `String` without touching literal `+`,
/// returning `Err(ProtocolError::InvalidUtf8)` on invalid UTF-8 byte sequences.
pub fn percent_decode_strict(input: &str) -> Result<String, ProtocolError> {
    let bytes = input.as_bytes();
    if find_byte_swar(bytes, b'%').is_none() {
        return Ok(input.to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len());
    let lut = &HEX_LUT.0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = lut[bytes[i + 1] as usize];
            let lo = lut[bytes[i + 2] as usize];
            if (hi | lo) < 16 {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).map_err(|_| ProtocolError::InvalidUtf8)
}

/// Decodes `%XX` sequences without touching literal `+` (returns empty on invalid UTF-8).
pub fn percent_decode(input: &str) -> String {
    percent_decode_strict(input).unwrap_or_default()
}

/// Encodes non-unreserved bytes per RFC 3986 (`A-Z a-z 0-9 - . _ ~` unescaped).
pub fn percent_encode(input: &str) -> String {
    let mut out = Vec::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(HEX_UPPER[(b >> 4) as usize]);
            out.push(HEX_UPPER[(b & 0x0F) as usize]);
        }
    }
    // SAFETY: only ASCII unreserved chars and `%XX` hex bytes are pushed.
    unsafe { String::from_utf8_unchecked(out) }
}

/// Zero-allocation iterator over `key=value` pairs separated by `&`.
#[derive(Debug, Clone)]
pub struct QueryIter<'a> {
    rest: &'a str,
}

impl<'a> QueryIter<'a> {
    /// Creates a query iterator, stripping an optional leading `?`.
    #[inline]
    pub fn new(query: &'a str) -> Self {
        Self {
            rest: query.strip_prefix('?').unwrap_or(query),
        }
    }
}

impl<'a> Iterator for QueryIter<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.rest.is_empty() {
                return None;
            }
            let (seg, tail) = match find_byte_swar(self.rest.as_bytes(), b'&') {
                Some(idx) => (&self.rest[..idx], &self.rest[idx + 1..]),
                None => (self.rest, ""),
            };
            self.rest = tail;
            if seg.is_empty() {
                continue;
            }
            return match find_byte_swar(seg.as_bytes(), b'=') {
                Some(eq) => Some((&seg[..eq], &seg[eq + 1..])),
                None => Some((seg, "")),
            };
        }
    }
}

/// Convenience constructor for [`QueryIter`].
#[inline]
pub fn query_iter(query: &str) -> QueryIter<'_> {
    QueryIter::new(query)
}
