//! Cache-aligned table-driven Base64 & Base64URL encoder/decoder.

use crate::protocol::error::ProtocolError;

const PAD: u8 = 0xFD;
const WS: u8 = 0xFE;
const INV: u8 = 0xFF;

#[repr(C, align(64))]
struct DecodeLut([u8; 256]);

const fn make_decode_lut() -> DecodeLut {
    let mut t = [INV; 256];
    let mut i = 0u8;
    while i < 26 {
        t[(b'A' + i) as usize] = i;
        t[(b'a' + i) as usize] = i + 26;
        i += 1;
    }
    let mut d = 0u8;
    while d < 10 {
        t[(b'0' + d) as usize] = d + 52;
        d += 1;
    }
    t[b'+' as usize] = 62;
    t[b'-' as usize] = 62;
    t[b'/' as usize] = 63;
    t[b'_' as usize] = 63;
    t[b'=' as usize] = PAD;
    t[b' ' as usize] = WS;
    t[b'\t' as usize] = WS;
    t[b'\r' as usize] = WS;
    t[b'\n' as usize] = WS;
    DecodeLut(t)
}

static DECODE_LUT: DecodeLut = make_decode_lut();
static ENCODE_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static ENCODE_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Decodes standard Base64 or Base64URL, with or without `=` padding,
/// ignoring embedded ASCII whitespace (` `, `\t`, `\r`, `\n`).
pub fn decode_base64_flexible(input: &str) -> Result<Vec<u8>, ProtocolError> {
    decode_base64_bytes(input.as_bytes())
}

/// Byte-slice variant of [`decode_base64_flexible`].
pub fn decode_base64_bytes(bytes: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::with_capacity((bytes.len() / 4).saturating_mul(3) + 3);
    let lut = &DECODE_LUT.0;
    let mut acc: u32 = 0;
    let mut count: u8 = 0;
    let mut saw_pad = false;

    for &b in bytes {
        let v = lut[b as usize];
        if v < 64 {
            if saw_pad {
                return Err(ProtocolError::InvalidBase64);
            }
            acc = (acc << 6) | (v as u32);
            count += 1;
            if count == 4 {
                out.push((acc >> 16) as u8);
                out.push((acc >> 8) as u8);
                out.push(acc as u8);
                acc = 0;
                count = 0;
            }
        } else if v == WS {
            continue;
        } else if v == PAD {
            saw_pad = true;
        } else {
            return Err(ProtocolError::InvalidBase64);
        }
    }

    match count {
        0 => Ok(out),
        1 => Err(ProtocolError::InvalidBase64),
        2 => {
            out.push((acc >> 4) as u8);
            Ok(out)
        }
        3 => {
            out.push((acc >> 10) as u8);
            out.push((acc >> 2) as u8);
            Ok(out)
        }
        _ => unreachable!(),
    }
}

fn encode_with_table(data: &[u8], table: &[u8; 64], pad: bool) -> String {
    let cap = data.len().div_ceil(3).saturating_mul(4);
    let mut out = Vec::with_capacity(cap);
    let chunks = data.chunks_exact(3);
    let rem = chunks.remainder();

    for c in chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(table[((n >> 18) & 0x3F) as usize]);
        out.push(table[((n >> 12) & 0x3F) as usize]);
        out.push(table[((n >> 6) & 0x3F) as usize]);
        out.push(table[(n & 0x3F) as usize]);
    }

    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(table[((n >> 18) & 0x3F) as usize]);
            out.push(table[((n >> 12) & 0x3F) as usize]);
            if pad {
                out.push(b'=');
                out.push(b'=');
            }
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(table[((n >> 18) & 0x3F) as usize]);
            out.push(table[((n >> 12) & 0x3F) as usize]);
            out.push(table[((n >> 6) & 0x3F) as usize]);
            if pad {
                out.push(b'=');
            }
        }
        _ => {}
    }

    // SAFETY: `table` and `b'='` contain strictly valid 7-bit ASCII bytes.
    unsafe { String::from_utf8_unchecked(out) }
}

/// Standard padded Base64 encoder (`+`, `/`, `=`).
pub fn encode_base64(data: &[u8]) -> String {
    encode_with_table(data, ENCODE_STD, true)
}

/// URL-safe unpadded Base64URL encoder (`-`, `_`, no `=`).
pub fn encode_base64_url_nopad(data: &[u8]) -> String {
    encode_with_table(data, ENCODE_URL, false)
}
