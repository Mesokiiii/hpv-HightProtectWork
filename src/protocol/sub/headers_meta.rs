//! Sanitization and decoding helpers for HTTP subscription metadata headers.

use crate::protocol::uri::{ascii_eq_ignore_case, decode_base64_flexible, percent_decode};

/// Maximum number of unrecognized custom/subscription headers retained.
pub const MAX_EXTRA_HEADERS: usize = 32;
/// Maximum byte length of a single decoded custom header value.
pub const MAX_EXTRA_VALUE_LEN: usize = 1024;
const MAX_ROUTING_VALUE_LEN: usize = 2048;
const MAX_INFO_URL_LEN: usize = 1024;
const MAX_FILENAME_LEN: usize = 256;
const MAX_PROVIDER_ID_LEN: usize = 128;

const EXTRA_PREFIXES: &[&str] = &[
    "x-", "profile-", "subscription-", "happ-", "ping-", "fragment-", "mux-",
    "dns-", "update-", "notification-", "provider-", "custom-", "routing-", "fallback-",
];

const NOISE_HEADERS: &[&str] = &[
    "x-content-type-options", "x-dns-prefetch-control", "x-download-options",
    "x-frame-options", "x-permitted-cross-domain-policies", "x-robots-tag",
    "x-xss-protection", "x-powered-by", "x-clacks-overhead", "x-cache",
    "x-request-id", "x-served-by", "x-timer", "x-varnish",
];

/// Decodes `base64:<encoded>` (case-insensitive) or percent-encoded header values,
/// stripping ASCII control characters and capping length at `<= 1024` bytes.
pub fn decode_header_value(raw: &str) -> String {
    let trimmed = raw.trim();
    let decoded = if trimmed.len() >= 7 && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"base64:") {
        decode_base64_flexible(trimmed[7..].trim()).map_or_else(
            |_| percent_decode(trimmed),
            |b| String::from_utf8(b).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        )
    } else {
        percent_decode(trimmed)
    };
    let mut out = String::with_capacity(decoded.len().min(MAX_EXTRA_VALUE_LEN));
    for c in decoded.chars().filter(|c| !c.is_ascii_control()) {
        if out.len() + c.len_utf8() > MAX_EXTRA_VALUE_LEN { break; }
        out.push(c);
    }
    out
}

/// Validates a subscription theme/icon/fallback URL: strictly public `https://`, `<= 512` B.
pub fn sanitize_theme_url(raw: &str) -> Option<String> {
    (raw.trim().len() <= 512).then(|| super::ssrf_guard::validate_public_https_url(raw).ok()).flatten()
}

/// Validates a `providerid` / `provider-id` header: printable ASCII, `1..=128` bytes, no controls.
pub fn sanitize_provider_id(raw: &str) -> Option<String> {
    let s = raw.trim();
    (!s.is_empty() && s.len() <= MAX_PROVIDER_ID_LEN && s.bytes().all(|b| (0x20..=0x7E).contains(&b)))
        .then(|| s.to_owned())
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
    let schemes: &[&str] = if allow_mailto { &["https://", "http://", "tg://", "mailto:"] } else { &["https://", "http://", "tg://"] };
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

/// Decodes and validates a `routing` / `routing-url` header (`<= 2048` bytes, no control chars).
pub fn sanitize_routing_value(raw: &str) -> Option<String> {
    if raw.bytes().any(|b| b.is_ascii_control()) { return None; }
    let decoded = decode_header_value(raw);
    let t = decoded.trim();
    (!t.is_empty() && t.len() <= MAX_ROUTING_VALUE_LEN && !t.bytes().any(|b| b.is_ascii_control()))
        .then(|| t.to_owned())
}

/// Parses boolean subscription flags (`true`/`1`/`yes` vs `false`/`0`/`no`).
pub fn parse_bool_header(raw: &str) -> Option<bool> {
    let s = raw.trim();
    if ascii_eq_ignore_case(s, "true") || s == "1" || ascii_eq_ignore_case(s, "yes") { Some(true) }
    else if ascii_eq_ignore_case(s, "false") || s == "0" || ascii_eq_ignore_case(s, "no") { Some(false) }
    else { None }
}

/// Extracts `filename*=UTF-8''<pct>` (preferred) or `filename="<name>"` / `filename=<name>`
/// from a `Content-Disposition` header value.
pub fn parse_content_disposition_name(raw: &str) -> Option<String> {
    let (mut ext_name, mut plain_name) = (None, None);
    for part in split_semi_unquoted(raw) {
        let Some((k, v)) = part.trim().split_once('=') else { continue };
        let (key, val) = (k.trim(), unquote_cd(v.trim()));
        if ascii_eq_ignore_case(key, "filename*") {
            let enc = val.split_once('\'').and_then(|(_, r)| r.split_once('\'')).map_or(val, |(_, e)| e);
            if let Some(clean) = clean_filename(&percent_decode(enc)) { ext_name = Some(clean); }
        } else if ascii_eq_ignore_case(key, "filename") {
            if let Some(clean) = clean_filename(&decode_header_value(val)) { plain_name = Some(clean); }
        }
    }
    ext_name.or(plain_name)
}

/// Captures an unrecognized subscription/custom header into `extra` (capped at 32 entries),
/// filtering out generic HTTP/CDN/web security noise headers.
pub fn upsert_extra_header(extra: &mut Vec<(String, String)>, name: &str, val: &str) {
    let key = name.to_ascii_lowercase();
    if key.len() > 128 || key.bytes().any(|b| b.is_ascii_control())
        || is_noise_header(&key) || !EXTRA_PREFIXES.iter().any(|p| key.starts_with(p))
    { return; }
    let decoded = decode_header_value(val);
    let cleaned = decoded.trim();
    if cleaned.is_empty() || cleaned.len() > MAX_EXTRA_VALUE_LEN { return; }
    if let Some((_, slot)) = extra.iter_mut().find(|(k, _)| k == &key) { *slot = cleaned.to_owned(); }
    else if extra.len() < MAX_EXTRA_HEADERS { extra.push((key, cleaned.to_owned())); }
}

#[inline]
fn is_noise_header(key: &str) -> bool { key.starts_with("x-amz-") || key.starts_with("x-cf-") || NOISE_HEADERS.contains(&key) }
fn split_semi_unquoted(s: &str) -> Vec<&str> {
    let (mut out, mut in_quotes, mut start) = (Vec::new(), false, 0);
    for (i, b) in s.bytes().enumerate() {
        if b == b'"' { in_quotes = !in_quotes; } else if b == b';' && !in_quotes { out.push(&s[start..i]); start = i + 1; }
    }
    out.push(&s[start..]); out
}
#[inline]
fn unquote_cd(val: &str) -> &str { val.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(val) }
fn clean_filename(raw: &str) -> Option<String> {
    let stripped: String = raw.chars().filter(|c| !c.is_ascii_control()).collect();
    let t = stripped.trim();
    (!t.is_empty() && t.len() <= MAX_FILENAME_LEN).then(|| t.to_owned())
}
