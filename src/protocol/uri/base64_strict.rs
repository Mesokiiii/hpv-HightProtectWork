//! Strict single-alphabet, non-whitespace Base64URL (unpadded) decoder.

use crate::protocol::error::ProtocolError;

/// Decodes unpadded RFC 4648 URL-safe Base64 (`A-Z`, `a-z`, `0-9`, `-`, `_`).
///
/// Rejects whitespace, padding (`=`), standard-alphabet chars (`+`, `/`),
/// truncated quanta (`len % 4 == 1`), and non-canonical trailing padding bits.
pub fn decode_base64_url_nopad_strict(input: &str) -> Result<Vec<u8>, ProtocolError> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(ProtocolError::InvalidBase64);
    }
    let mut out = Vec::with_capacity((bytes.len() / 4).saturating_mul(3) + 2);
    let mut acc: u32 = 0;
    let mut count: u8 = 0;

    for &b in bytes {
        let v = decode_url_char(b).ok_or(ProtocolError::InvalidBase64)?;
        acc = (acc << 6) | (v as u32);
        count += 1;
        if count == 4 {
            out.push((acc >> 16) as u8);
            out.push((acc >> 8) as u8);
            out.push(acc as u8);
            acc = 0;
            count = 0;
        }
    }
    match count {
        0 => Ok(out),
        2 if (acc & 0x0F) == 0 => {
            out.push((acc >> 4) as u8);
            Ok(out)
        }
        3 if (acc & 0x03) == 0 => {
            out.push((acc >> 10) as u8);
            out.push((acc >> 2) as u8);
            Ok(out)
        }
        _ => Err(ProtocolError::InvalidBase64),
    }
}

#[inline]
const fn decode_url_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}
