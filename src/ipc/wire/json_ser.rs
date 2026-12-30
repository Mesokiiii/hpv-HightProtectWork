//! Compact JSON serializer with strict nesting depth cap (`<= MAX_JSON_DEPTH`).

use std::fmt::Write as _;

use crate::ipc::IpcError;

use super::json_mini::{JsonVal, MAX_JSON_DEPTH};
use super::json_num::validate_rfc8259_number;
use super::json_str::push_escaped_str;

/// Serializes `val` into compact JSON, returning an error if nesting exceeds
/// [`MAX_JSON_DEPTH`].
pub fn try_to_json_string(val: &JsonVal) -> Result<String, IpcError> {
    let mut out = String::with_capacity(64);
    write_val(val, 0, &mut out)?;
    Ok(out)
}

/// Serializes `val` into compact JSON.
///
/// If an externally constructed AST exceeds [`MAX_JSON_DEPTH`], emits `"null"`
/// for the overflowing subtree rather than risking stack overflow.
pub fn to_json_string(val: &JsonVal) -> String {
    match try_to_json_string(val) {
        Ok(s) => s,
        Err(_) => {
            let mut out = String::with_capacity(64);
            write_val_clamped(val, 0, &mut out);
            out
        }
    }
}

fn write_val(val: &JsonVal, depth: usize, out: &mut String) -> Result<(), IpcError> {
    match val {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Bool(true) => out.push_str("true"),
        JsonVal::Bool(false) => out.push_str("false"),
        JsonVal::Int(n) => {
            let _ = write!(out, "{n}");
        }
        JsonVal::Float(s) => {
            let _ = validate_rfc8259_number(s)?;
            out.push_str(s);
        }
        JsonVal::Str(s) => push_escaped_str(out, s),
        JsonVal::Array(items) => {
            let next = depth + 1;
            if next > MAX_JSON_DEPTH {
                return Err(IpcError::JsonDepthExceeded { max: MAX_JSON_DEPTH });
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_val(item, next, out)?;
            }
            out.push(']');
        }
        JsonVal::Object(entries) => {
            let next = depth + 1;
            if next > MAX_JSON_DEPTH {
                return Err(IpcError::JsonDepthExceeded { max: MAX_JSON_DEPTH });
            }
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_escaped_str(out, k);
                out.push(':');
                write_val(v, next, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_val_clamped(val: &JsonVal, depth: usize, out: &mut String) {
    match val {
        JsonVal::Array(items) if depth < MAX_JSON_DEPTH => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_val_clamped(item, depth + 1, out);
            }
            out.push(']');
        }
        JsonVal::Object(entries) if depth < MAX_JSON_DEPTH => {
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_escaped_str(out, k);
                out.push(':');
                write_val_clamped(v, depth + 1, out);
            }
            out.push('}');
        }
        JsonVal::Array(_) | JsonVal::Object(_) => out.push_str("null"),
        other => {
            if write_val(other, depth, out).is_err() {
                out.push_str("null");
            }
        }
    }
}
