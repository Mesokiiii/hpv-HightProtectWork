//! Sanitization and decoding helpers for HTTP subscription metadata headers.

use crate::protocol::uri::{ascii_eq_ignore_case, decode_base64_flexible, percent_decode};

pub use super::headers_sanitize::{
    parse_content_disposition_name, upsert_extra_header, MAX_EXTRA_HEADERS, MAX_EXTRA_VALUE_LEN,
};
pub(crate) use super::headers_sanitize::is_unsafe_text_char;

const MAX_ROUTING_VALUE_LEN: usize = 2048;
const MAX_INFO_URL_LEN: usize = 1024;
const MAX_PROVIDER_ID_LEN: usize = 128;

/// Decodes `base64:<encoded>` (case-insensitive) or percent-encoded header values,
/// stripping ASCII/C1/BiDi control characters and capping length at `<= 1024` bytes.
pub fn decode_header_value(raw: &str) -> String {
    decode_header_value_limited(raw, MAX_EXTRA_VALUE_LEN)
}

/// Like [`decode_header_value`], with an explicit UTF-8 byte cap `max_len`.
pub fn decode_header_value_limited(raw: &str, max_len: usize) -> String {
    let decoded = decode_header_raw(raw);
    let mut out = String::with_capacity(decoded.len().min(max_len));
    for c in decoded.chars().filter(|&c| !is_unsafe_text_char(c)) {
        if out.len() + c.len_utf8() > max_len { break; }
        out.push(c);
    }
    out
}

fn decode_header_raw(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"base64:") {
        decode_base64_flexible(trimmed[7..].trim()).map_or_else(
            |_| percent_decode(trimmed),
            |b| String::from_utf8(b).unwrap_or_default(),
        )
    } else {
        percent_decode(trimmed)
    }
}

/// Validates a subscription theme/icon/fallback URL: strictly public `https://`, `<= 512` B.
pub fn sanitize_theme_url(raw: &str) -> Option<String> {
    (raw.trim().len() <= 512).then(|| super::ssrf_guard::validate_public_https_url(raw).ok()).flatten()
}

/// Validates a `providerid` / `provider-id` / `sub_id` header: `[A-Za-z0-9._-]`,
/// `1..=128` bytes, no `.` alone and no `..`.
pub fn sanitize_provider_id(raw: &str) -> Option<String> {
    let s = raw.trim();
    let ok = !s.is_empty()
        && s.len() <= MAX_PROVIDER_ID_LEN
        && s != "."
        && !s.contains("..")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    ok.then(|| s.to_owned())
}

/// Validates informational/renew URLs (`https://`, `http://`, `tg://`, and optionally `mailto:`),
/// restricting to printable ASCII `0x21..=0x7E`, blocking shell metachars, and rejecting `@`
/// in `http(s)://` authority (and `tg://`), allowing `@` only for `mailto:`.
pub fn sanitize_info_url(raw: &str, allow_mailto: bool) -> Option<String> {
    let (s, b) = (raw.trim(), raw.trim().as_bytes());
    let ok = !s.is_empty() && b.len() <= MAX_INFO_URL_LEN && b.iter().all(|&c| {
        (0x21..=0x7E).contains(&c) && !matches!(c, b'\\' | b'"' | b'\'' | b'`' | b'<' | b'>' | b'|' | b'^' | b';' | b'$')
    });
    if !ok { return None; }
    let schemes: &[&str] = if allow_mailto {
        &["https://", "http://", "tg://", "mailto:"]
    } else {
        &["https://", "http://", "tg://"]
    };
    schemes.iter().find_map(|&scheme| {
        let n = scheme.len();
        if b.len() <= n || !b[..n].eq_ignore_ascii_case(scheme.as_bytes()) { return None; }
        let rest = &s[n..];
        if scheme == "https://" || scheme == "http://" {
            let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
            if auth.is_empty() || auth.contains('@') { return None; }
        } else if scheme == "tg://" && rest.contains('@') {
            return None;
        }
        Some(format!("{scheme}{rest}"))
    })
}

/// Decodes and validates a `routing` / `routing-url` header (`<= 2048` bytes, no control/BiDi chars).
pub fn sanitize_routing_value(raw: &str) -> Option<String> {
    if raw.chars().any(is_unsafe_text_char) { return None; }
    let decoded = decode_header_value_limited(raw, MAX_ROUTING_VALUE_LEN + 1);
    let t = decoded.trim();
    (!t.is_empty() && t.len() <= MAX_ROUTING_VALUE_LEN && !t.chars().any(is_unsafe_text_char))
        .then(|| t.to_owned())
}

/// Parses boolean subscription flags (`true`/`1`/`yes` vs `false`/`0`/`no`).
pub fn parse_bool_header(raw: &str) -> Option<bool> {
    let s = raw.trim();
    if ascii_eq_ignore_case(s, "true") || s == "1" || ascii_eq_ignore_case(s, "yes") { Some(true) }
    else if ascii_eq_ignore_case(s, "false") || s == "0" || ascii_eq_ignore_case(s, "no") { Some(false) }
    else { None }
}
