//! RFC 8259 JSON number grammar validator shared by parser and serializer.

use crate::ipc::IpcError;

/// Validates `s` against strict RFC 8259 number syntax:
/// `[ "-" ] ( "0" | [1-9][0-9]* ) [ "." [0-9]+ ] [ ("e"|"E") ["+"|"-"] [0-9]+ ]`.
///
/// Returns `Ok(is_float)` when valid and (for floats) finite as `f64`.
pub(super) fn validate_rfc8259_number(s: &str) -> Result<bool, IpcError> {
    let b = s.as_bytes();
    let mut pos = 0usize;
    if b.get(pos) == Some(&b'-') {
        pos += 1;
    }
    match b.get(pos) {
        Some(b'0') => {
            pos += 1;
            if matches!(b.get(pos), Some(b'0'..=b'9')) {
                return Err(IpcError::JsonSyntax("leading zero in number".into()));
            }
        }
        Some(b'1'..=b'9') => {
            pos += count_digits(&b[pos..]);
        }
        _ => return Err(IpcError::JsonSyntax("invalid number".into())),
    }
    let mut is_float = false;
    if b.get(pos) == Some(&b'.') {
        is_float = true;
        pos += 1;
        let frac = count_digits(&b[pos..]);
        if frac == 0 {
            return Err(IpcError::JsonSyntax("invalid float fraction".into()));
        }
        pos += frac;
    }
    if matches!(b.get(pos), Some(b'e' | b'E')) {
        is_float = true;
        pos += 1;
        if matches!(b.get(pos), Some(b'+' | b'-')) {
            pos += 1;
        }
        let exp = count_digits(&b[pos..]);
        if exp == 0 {
            return Err(IpcError::JsonSyntax("invalid float exponent".into()));
        }
        pos += exp;
    }
    if pos != b.len() {
        return Err(IpcError::JsonSyntax("malformed number syntax".into()));
    }
    if is_float && !s.parse::<f64>().is_ok_and(f64::is_finite) {
        return Err(IpcError::JsonSyntax("non-finite float".into()));
    }
    Ok(is_float)
}

#[inline]
fn count_digits(bytes: &[u8]) -> usize {
    let mut n = 0usize;
    while matches!(bytes.get(n), Some(b'0'..=b'9')) {
        n += 1;
    }
    n
}