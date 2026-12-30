//! Zero-dependency JSON string unescaper (including UTF-16 surrogate pairs) for `vmess://`.

use crate::protocol::error::ProtocolError;

/// Parses a JSON string literal starting at `b[i] == b'"'`, returning `(decoded, next_index)`.
pub fn parse_json_string(b: &[u8], mut i: usize) -> Result<(String, usize), ProtocolError> {
    if i >= b.len() || b[i] != b'"' {
        return Err(ProtocolError::InvalidJson("expected '\"'"));
    }
    i += 1;
    let mut out = String::new();
    while i < b.len() {
        match b[i] {
            b'"' => return Ok((out, i + 1)),
            b'\\' => {
                i = decode_escape(b, i + 1, &mut out)?;
            }
            _ => {
                let start = i;
                while i < b.len() && b[i] != b'"' && b[i] != b'\\' {
                    if b[i] < 0x20 {
                        return Err(ProtocolError::InvalidJson("unescaped control character"));
                    }
                    i += 1;
                }
                let s = core::str::from_utf8(&b[start..i])
                    .map_err(|_| ProtocolError::InvalidUtf8)?;
                out.push_str(s);
            }
        }
    }
    Err(ProtocolError::InvalidJson("unterminated string"))
}

fn decode_escape(b: &[u8], mut i: usize, out: &mut String) -> Result<usize, ProtocolError> {
    if i >= b.len() {
        return Err(ProtocolError::InvalidJson("dangling escape"));
    }
    match b[i] {
        b'"' => out.push('"'),
        b'\\' => out.push('\\'),
        b'/' => out.push('/'),
        b'b' => out.push('\u{0008}'),
        b'f' => out.push('\u{000C}'),
        b'n' => out.push('\n'),
        b'r' => out.push('\r'),
        b't' => out.push('\t'),
        b'u' => {
            let code = parse_hex4(b, i + 1)?;
            i += 4;
            if (0xD800..=0xDBFF).contains(&code) {
                if i + 6 >= b.len() || b[i + 1] != b'\\' || b[i + 2] != b'u' {
                    return Err(ProtocolError::InvalidJson("lone high surrogate"));
                }
                let lo = parse_hex4(b, i + 3)?;
                if !(0xDC00..=0xDFFF).contains(&lo) {
                    return Err(ProtocolError::InvalidJson("invalid low surrogate"));
                }
                let cp = 0x10000 + (((code as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                let ch = char::from_u32(cp)
                    .ok_or(ProtocolError::InvalidJson("invalid surrogate scalar"))?;
                out.push(ch);
                i += 6;
            } else if (0xDC00..=0xDFFF).contains(&code) {
                return Err(ProtocolError::InvalidJson("lone low surrogate"));
            } else {
                let ch = char::from_u32(code as u32)
                    .ok_or(ProtocolError::InvalidJson("invalid unicode scalar"))?;
                out.push(ch);
            }
        }
        _ => return Err(ProtocolError::InvalidJson("unknown escape")),
    }
    Ok(i + 1)
}

fn parse_hex4(b: &[u8], idx: usize) -> Result<u16, ProtocolError> {
    if idx + 4 > b.len() {
        return Err(ProtocolError::InvalidJson("truncated \\u escape"));
    }
    let mut acc = 0u16;
    for &c in &b[idx..idx + 4] {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u16,
            b'a'..=b'f' => (c - b'a' + 10) as u16,
            b'A'..=b'F' => (c - b'A' + 10) as u16,
            _ => return Err(ProtocolError::InvalidJson("invalid hex in \\u escape")),
        };
        acc = (acc << 4) | d;
    }
    Ok(acc)
}
