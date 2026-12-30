//! JSON string escaping and unescaping helpers (RFC 8259 compliant).

use crate::ipc::IpcError;

/// Appends `s` as a quoted, properly escaped JSON string to `out`.
pub(super) fn push_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.push_str("\\u00");
                out.push(hex_nibble(b >> 4));
                out.push(hex_nibble(b & 0x0F));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parses a JSON string starting right at the opening `"` at `src[*pos]`.
pub(super) fn parse_json_string(src: &str, pos: &mut usize) -> Result<String, IpcError> {
    let bytes = src.as_bytes();
    if bytes.get(*pos) != Some(&b'"') {
        return Err(IpcError::JsonSyntax("expected '\"'".into()));
    }
    *pos += 1;

    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'"' {
            *pos += 1;
            return Ok(out);
        }
        if b < 0x20 {
            return Err(IpcError::JsonSyntax("unescaped control char".into()));
        }
        if b == b'\\' {
            *pos += 1;
            decode_escape(bytes, pos, &mut out)?;
            continue;
        }
        // Copy a valid UTF-8 scalar directly from `src`.
        let ch = src[*pos..]
            .chars()
            .next()
            .ok_or_else(|| IpcError::JsonSyntax("invalid utf-8".into()))?;
        out.push(ch);
        *pos += ch.len_utf8();
    }
    Err(IpcError::JsonSyntax("unterminated string".into()))
}

fn decode_escape(bytes: &[u8], pos: &mut usize, out: &mut String) -> Result<(), IpcError> {
    let esc = *bytes
        .get(*pos)
        .ok_or_else(|| IpcError::JsonSyntax("truncated escape".into()))?;
    *pos += 1;
    match esc {
        b'"' => out.push('"'),
        b'\\' => out.push('\\'),
        b'/' => out.push('/'),
        b'b' => out.push('\x08'),
        b'f' => out.push('\x0C'),
        b'n' => out.push('\n'),
        b'r' => out.push('\r'),
        b't' => out.push('\t'),
        b'u' => decode_unicode_escape(bytes, pos, out)?,
        _ => return Err(IpcError::JsonSyntax("invalid escape sequence".into())),
    }
    Ok(())
}

fn decode_unicode_escape(bytes: &[u8], pos: &mut usize, out: &mut String) -> Result<(), IpcError> {
    let u1 = read_hex4(bytes, pos)?;
    let cp = if (0xD800..=0xDBFF).contains(&u1) {
        if bytes.get(*pos..*pos + 2) != Some(b"\\u") {
            return Err(IpcError::JsonSyntax("missing low surrogate".into()));
        }
        *pos += 2;
        let u2 = read_hex4(bytes, pos)?;
        if !(0xDC00..=0xDFFF).contains(&u2) {
            return Err(IpcError::JsonSyntax("invalid low surrogate".into()));
        }
        0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00))
    } else if (0xDC00..=0xDFFF).contains(&u1) {
        return Err(IpcError::JsonSyntax("lone low surrogate".into()));
    } else {
        u1 as u32
    };
    if cp == 0 {
        return Err(IpcError::JsonSyntax("NUL unicode escape \\u0000 rejected".into()));
    }
    let ch = char::from_u32(cp).ok_or_else(|| IpcError::JsonSyntax("invalid codepoint".into()))?;
    out.push(ch);
    Ok(())
}

fn read_hex4(bytes: &[u8], pos: &mut usize) -> Result<u16, IpcError> {
    if *pos + 4 > bytes.len() {
        return Err(IpcError::JsonSyntax("truncated \\u escape".into()));
    }
    let mut val = 0u16;
    for &b in &bytes[*pos..*pos + 4] {
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u16,
            b'a'..=b'f' => (b - b'a' + 10) as u16,
            b'A'..=b'F' => (b - b'A' + 10) as u16,
            _ => return Err(IpcError::JsonSyntax("invalid hex in \\u".into())),
        };
        val = (val << 4) | digit;
    }
    *pos += 4;
    Ok(val)
}

#[inline]
fn hex_nibble(n: u8) -> char {
    match n & 0x0F {
        0..=9 => (b'0' + (n & 0x0F)) as char,
        v => (b'a' + (v - 10)) as char,
    }
}
