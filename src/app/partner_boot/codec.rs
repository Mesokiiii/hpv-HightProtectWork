//! Canonical signing transcript and strict field sanitizers for `partner_bootstrap.json`.

use crate::ipc::wire::json_mini::JsonVal;
use crate::protocol::partner::PolicyFlags;
use crate::protocol::sub::meta::POLICY_SERVER_MASK;
use crate::protocol::uri::decode_base64_flexible;

use super::BootstrapSignInput;

fn push_lb(dst: &mut Vec<u8>, b: &[u8]) {
    dst.extend_from_slice(&(b.len() as u32).to_le_bytes());
    dst.extend_from_slice(b);
}

fn push_opt(dst: &mut Vec<u8>, v: Option<&str>) {
    if let Some(s) = v { dst.push(1); push_lb(dst, s.as_bytes()); } else { dst.push(0); }
}

pub(super) fn canonical_payload(i: &BootstrapSignInput<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"NHPW-BOOTSTRAP-V2\0");
    push_lb(&mut out, i.provider_id.as_bytes());
    push_lb(&mut out, i.brand_name.as_bytes());
    push_lb(&mut out, i.brand_tagline.as_bytes());
    out.extend_from_slice(i.provider_pk);
    push_opt(&mut out, i.manifest_url);
    push_opt(&mut out, i.telegram_bot_url);
    push_opt(&mut out, i.preseeded_crypt1);
    out.extend_from_slice(&(i.default_policy & POLICY_SERVER_MASK).to_le_bytes());
    let accent_up = i.accent_hex.map(str::to_ascii_uppercase);
    push_opt(&mut out, accent_up.as_deref());
    push_opt(&mut out, i.support_url);
    push_opt(&mut out, i.renew_url);
    out.extend_from_slice(&i.issued_at.to_le_bytes());
    out
}

pub(super) fn opt_str<'a>(root: &'a JsonVal, key: &str) -> Option<&'a str> {
    root.get(key).and_then(JsonVal::as_str).map(str::trim).filter(|s| !s.is_empty())
}

pub(super) fn opt_sanitized(root: &JsonVal, key: &str, f: fn(&str) -> Option<String>) -> Result<Option<String>, String> {
    opt_str(root, key).map(|s| f(s).ok_or_else(|| format!("invalid {key}"))).transpose()
}

pub(super) fn is_bidi_or_zw(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

pub(super) fn opt_clean_text(root: &JsonVal, key: &str, max_len: usize) -> Result<Option<String>, String> {
    let Some(s) = opt_str(root, key) else { return Ok(None); };
    if s.bytes().any(|b| b.is_ascii_control()) { return Err(format!("invalid {key}")); }
    let clean: String = s.chars().filter(|&c| !is_bidi_or_zw(c)).collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() { return Ok(None); }
    if trimmed.len() > max_len { Err(format!("invalid {key}")) } else { Ok(Some(trimmed.to_owned())) }
}

pub(super) fn parse_policy_field(root: &JsonVal) -> Result<u64, String> {
    match root.get("default_policy") {
        None | Some(JsonVal::Null) => Ok(0),
        Some(JsonVal::Int(n)) => u64::try_from(*n).map(|v| v & POLICY_SERVER_MASK).map_err(|_| "negative default_policy".into()),
        Some(JsonVal::Str(s)) => PolicyFlags::parse_provider_csv(s).map(|p| p.0),
        Some(_) => Err("invalid default_policy".into()),
    }
}

pub(super) fn sanitize_accent_hex(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    (b.len() == 7 && b[0] == b'#' && b[1..].iter().all(u8::is_ascii_hexdigit)).then(|| raw.to_ascii_uppercase())
}

pub(super) fn decode_key_or_sig<const N: usize>(raw: &str) -> Option<[u8; N]> {
    let s = raw.trim();
    let body = if s.len() > 8 && s.as_bytes()[..8].eq_ignore_ascii_case(b"ed25519:") { s[8..].trim() } else { s };
    if body.len() == N * 2 && body.bytes().all(|c| c.is_ascii_hexdigit()) {
        let mut out = [0u8; N];
        for i in 0..N { out[i] = u8::from_str_radix(&body[i * 2..i * 2 + 2], 16).ok()?; }
        return Some(out);
    }
    decode_base64_flexible(body).ok()?.try_into().ok()
}
