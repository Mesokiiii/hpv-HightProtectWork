//! Strict RFC 8259 JSON string escaping and field sanitization helpers.

use std::fmt::Write;

use crate::storage::StorageError;

/// Maximum allowed length for a single sanitized configuration string field.
const MAX_CONFIG_STR_LEN: usize = 4096;

/// Rejects control characters and oversized values in security-sensitive config fields.
pub(crate) fn sanitize_field<'a>(s: &'a str, label: &'static str) -> Result<&'a str, StorageError> {
    if s.len() > MAX_CONFIG_STR_LEN {
        return Err(StorageError::InvalidFormat(label));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(StorageError::InvalidFormat(label));
    }
    Ok(s)
}

/// Appends a quoted, fully escaped RFC 8259 JSON string literal to `out`.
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
