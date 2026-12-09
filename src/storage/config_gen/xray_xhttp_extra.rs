//! Strictly sanitized allowlist emitter for Xray XHTTP `extra` JSON settings.

use crate::ipc::wire::json_mini::{parse_json, JsonVal};
use crate::protocol::ServerProfile;
use crate::storage::config_gen::json_fmt::{
    push_kv_bool, push_kv_str, push_kv_u64, sanitize_field,
};
use crate::storage::StorageError;

const MAX_XHTTP_EXTRA_BYTES: usize = 2048;
const MAX_EXTRA_HEADERS: usize = 8;

/// Parses, allowlist-filters, and appends `,"extra":{...}` for XHTTP profiles.
///
/// Unknown/dangerous keys (`downloadSettings`, `sockopt`, etc.) are silently stripped.
pub(crate) fn append_xhttp_extra(out: &mut String, p: &ServerProfile) -> Result<(), StorageError> {
    let Some(raw) = p.get_extra("extra") else { return Ok(()); };
    if raw.len() > MAX_XHTTP_EXTRA_BYTES {
        return Err(StorageError::InvalidFormat("xhttp extra exceeds 2048 bytes"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() { return Ok(()); }
    let parsed = parse_json(trimmed)
        .map_err(|_| StorageError::InvalidFormat("invalid xhttp extra json"))?;
    let JsonVal::Object(entries) = parsed else {
        return Err(StorageError::InvalidFormat("invalid xhttp extra json"));
    };
    let mut buf = String::with_capacity(256);
    let mut has_field = false;
    let mut seen: u16 = 0;
    for (key, val) in &entries {
        let Some((bit, kind)) = top_key_spec(key) else { continue; };
        if (seen & bit) != 0 { continue; }
        let emitted = match kind {
            TopKind::Range => emit_range_or_int(&mut buf, has_field, key, val),
            TopKind::Bool => match val {
                JsonVal::Bool(b) => { push_kv_bool(&mut buf, has_field, key, *b); true }
                _ => false,
            },
            TopKind::Headers => emit_headers(&mut buf, has_field, val)?,
            TopKind::Xmux => emit_xmux(&mut buf, has_field, val),
        };
        if emitted {
            seen |= bit;
            has_field = true;
        }
    }
    if has_field {
        out.push_str(",\"extra\":{");
        out.push_str(&buf);
        out.push('}');
    }
    Ok(())
}

#[derive(Copy, Clone)]
enum TopKind { Range, Bool, Headers, Xmux }

fn top_key_spec(key: &str) -> Option<(u16, TopKind)> {
    match key {
        "xPaddingBytes" => Some((1 << 0, TopKind::Range)),
        "noGRPCHeader" => Some((1 << 1, TopKind::Bool)),
        "noSSEHeader" => Some((1 << 2, TopKind::Bool)),
        "scMaxEachPostBytes" => Some((1 << 3, TopKind::Range)),
        "scMinPostsIntervalMs" => Some((1 << 4, TopKind::Range)),
        "scMaxBufferedPosts" => Some((1 << 5, TopKind::Range)),
        "scStreamUpServerSecs" => Some((1 << 6, TopKind::Range)),
        "headers" => Some((1 << 7, TopKind::Headers)),
        "xmux" => Some((1 << 8, TopKind::Xmux)),
        _ => None,
    }
}

fn xmux_key_bit(key: &str) -> Option<u8> {
    match key {
        "maxConcurrency" => Some(1 << 0),
        "maxConnections" => Some(1 << 1),
        "cMaxReuseTimes" => Some(1 << 2),
        "hMaxRequestTimes" => Some(1 << 3),
        "hMaxReusableSecs" => Some(1 << 4),
        "hKeepAlivePeriod" => Some(1 << 5),
        _ => None,
    }
}

fn emit_range_or_int(out: &mut String, comma: bool, key: &str, val: &JsonVal) -> bool {
    match val {
        JsonVal::Int(n) if *n >= 0 => { push_kv_u64(out, comma, key, *n as u64); true }
        JsonVal::Str(s) if is_valid_range_str(s) => { push_kv_str(out, comma, key, s); true }
        _ => false,
    }
}

fn emit_headers(out: &mut String, comma: bool, val: &JsonVal) -> Result<bool, StorageError> {
    let Some(entries) = val.as_object() else { return Ok(false); };
    let mut sub = String::new();
    let mut seen: Vec<&str> = Vec::with_capacity(MAX_EXTRA_HEADERS);
    for (k, v) in entries {
        if seen.len() >= MAX_EXTRA_HEADERS { break; }
        let Some(vs) = v.as_str() else { continue; };
        let k = sanitize_field(k.trim(), "invalid xhttp extra header name")?;
        if k.is_empty() || seen.contains(&k) { continue; }
        let vs = sanitize_field(vs, "invalid xhttp extra header value")?;
        push_kv_str(&mut sub, !seen.is_empty(), k, vs);
        seen.push(k);
    }
    if seen.is_empty() { return Ok(false); }
    if comma { out.push(','); }
    out.push_str("\"headers\":{");
    out.push_str(&sub);
    out.push('}');
    Ok(true)
}

fn emit_xmux(out: &mut String, comma: bool, val: &JsonVal) -> bool {
    let Some(entries) = val.as_object() else { return false; };
    let mut sub = String::new();
    let mut has_field = false;
    let mut seen: u8 = 0;
    for (k, v) in entries {
        let Some(bit) = xmux_key_bit(k) else { continue; };
        if (seen & bit) != 0 { continue; }
        if emit_range_or_int(&mut sub, has_field, k, v) {
            seen |= bit;
            has_field = true;
        }
    }
    if !has_field { return false; }
    if comma { out.push(','); }
    out.push_str("\"xmux\":{");
    out.push_str(&sub);
    out.push('}');
    true
}

fn is_valid_range_str(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 { return false; }
    match s.split_once('-') {
        Some((lo, hi)) => matches!((parse_u64(lo), parse_u64(hi)), (Some(a), Some(b)) if a <= b),
        None => parse_u64(s).is_some(),
    }
}

fn parse_u64(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten()
}
