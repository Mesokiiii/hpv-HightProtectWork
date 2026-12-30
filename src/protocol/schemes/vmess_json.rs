//! Minimal zero-dependency JSON flat-object field scanner for `vmess://` payloads.

use crate::protocol::error::ProtocolError;
use crate::protocol::schemes::vmess_str::parse_json_string;

/// Scans top-level `"key": value` pairs of a JSON object, invoking `cb(key, value)`.
/// Handles strings, numbers, booleans, and skips nested objects/arrays cleanly.
pub fn scan_json_object<F>(input: &str, mut cb: F) -> Result<(), ProtocolError>
where
    F: FnMut(&str, String),
{
    let b = input.as_bytes();
    let mut i = skip_ws(b, 0);
    if i >= b.len() || b[i] != b'{' {
        return Err(ProtocolError::InvalidJson("expected '{'"));
    }
    i = skip_ws(b, i + 1);
    while i < b.len() && b[i] != b'}' {
        let (key, next_i) = parse_json_string(b, i)?;
        i = skip_ws(b, next_i);
        if i >= b.len() || b[i] != b':' {
            return Err(ProtocolError::InvalidJson("expected ':'"));
        }
        i = skip_ws(b, i + 1);
        if i >= b.len() {
            return Err(ProtocolError::InvalidJson("unexpected EOF in value"));
        }
        match b[i] {
            b'"' => {
                let (val, ni) = parse_json_string(b, i)?;
                cb(&key, val);
                i = ni;
            }
            b'{' | b'[' => {
                i = skip_nested(b, i)?;
            }
            _ => {
                let start = i;
                while i < b.len() && !matches!(b[i], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n') {
                    i += 1;
                }
                let raw = &input[start..i];
                if raw != "null" {
                    cb(&key, raw.to_owned());
                }
            }
        }
        i = skip_ws(b, i);
        if i < b.len() && b[i] == b',' {
            i = skip_ws(b, i + 1);
        } else if i < b.len() && b[i] == b'}' {
            break;
        } else {
            return Err(ProtocolError::InvalidJson("expected ',' or '}'"));
        }
    }
    if i >= b.len() || b[i] != b'}' {
        return Err(ProtocolError::InvalidJson("unclosed '{'"));
    }
    if skip_ws(b, i + 1) != b.len() {
        return Err(ProtocolError::InvalidJson("trailing garbage after '}'"));
    }
    Ok(())
}

#[inline]
fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn skip_nested(b: &[u8], mut i: usize) -> Result<usize, ProtocolError> {
    let mut stack: Vec<u8> = Vec::new();
    while i < b.len() {
        match b[i] {
            b'"' => {
                let (_, ni) = parse_json_string(b, i)?;
                i = ni;
                continue;
            }
            b'{' | b'[' => {
                if stack.len() >= 64 {
                    return Err(ProtocolError::InvalidJson("nesting too deep"));
                }
                stack.push(if b[i] == b'{' { b'}' } else { b']' });
            }
            c @ (b'}' | b']') => {
                if stack.pop() != Some(c) {
                    return Err(ProtocolError::InvalidJson("mismatched nested bracket"));
                }
                if stack.is_empty() {
                    return Ok(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err(ProtocolError::InvalidJson("unclosed nested structure"))
}
