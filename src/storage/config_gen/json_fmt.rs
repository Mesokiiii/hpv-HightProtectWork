//! Strict RFC 8259 JSON string escaping and field sanitization helpers.

use std::fmt::Write;

use crate::storage::StorageError;

/// Maximum allowed length for a single sanitized configuration string field.
const MAX_CONFIG_STR_LEN: usize = 4096;

/// Returns `true` for C0/DEL, C1 (`U+0080..=U+009F`), bidi controls, or line/paragraph separators.
#[inline]
pub(crate) fn is_forbidden_char(ch: char) -> bool {
    let cp = ch as u32;
    cp < 0x20
        || cp == 0x7F
        || (0x0080..=0x009F).contains(&cp)
        || (0x202A..=0x202E).contains(&cp)
        || (0x2066..=0x2069).contains(&cp)
        || matches!(cp, 0x2028 | 0x2029)
}

/// Rejects control, C1, bidi, separator characters, and oversized config string values.
pub(crate) fn sanitize_field<'a>(s: &'a str, label: &'static str) -> Result<&'a str, StorageError> {
    if s.len() > MAX_CONFIG_STR_LEN {
        return Err(StorageError::InvalidFormat(label));
    }
    if s.chars().any(is_forbidden_char) {
        return Err(StorageError::InvalidFormat(label));
    }
    Ok(s)
}

/// Appends a quoted, fully escaped RFC 8259 JSON string literal to `out`,
/// stripping C1 (`U+0080..=U+009F`), bidi controls, and `U+2028`/`U+2029`.
pub(crate) fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if is_forbidden_char(c) => {}
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Appends `"key":"val"` with optional leading comma.
pub(crate) fn push_kv_str(out: &mut String, comma: bool, key: &str, val: &str) {
    if comma {
        out.push(',');
    }
    push_json_str(out, key);
    out.push(':');
    push_json_str(out, val);
}

/// Appends `"key":number` with optional leading comma.
pub(crate) fn push_kv_u64(out: &mut String, comma: bool, key: &str, val: u64) {
    if comma {
        out.push(',');
    }
    push_json_str(out, key);
    out.push(':');
    let _ = write!(out, "{val}");
}

/// Appends `"key":true|false` with optional leading comma.
pub(crate) fn push_kv_bool(out: &mut String, comma: bool, key: &str, val: bool) {
    if comma {
        out.push(',');
    }
    push_json_str(out, key);
    out.push_str(if val { ":true" } else { ":false" });
}

/// Appends `"key":["a","b",...]` with optional leading comma.
pub(crate) fn push_kv_str_array(out: &mut String, comma: bool, key: &str, items: &[String]) {
    if comma {
        out.push(',');
    }
    push_json_str(out, key);
    out.push_str(":[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
    out.push(']');
}
