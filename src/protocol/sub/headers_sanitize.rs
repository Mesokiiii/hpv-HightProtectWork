//! Character safety filters and `Content-Disposition` / extra-header helpers.

use crate::protocol::uri::{ascii_eq_ignore_case, percent_decode};

/// Maximum number of unrecognized custom/subscription headers retained.
pub const MAX_EXTRA_HEADERS: usize = 32;
/// Maximum byte length of a single decoded custom header value.
pub const MAX_EXTRA_VALUE_LEN: usize = 1024;
const MAX_FILENAME_LEN: usize = 256;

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

/// Returns `true` for ASCII controls, C1 controls (`U+0080..=U+009F`), and BiDi override/isolate chars.
#[inline]
pub(crate) fn is_unsafe_text_char(c: char) -> bool {
    c.is_ascii_control()
        || ('\u{0080}'..='\u{009F}').contains(&c)
        || c == '\u{061C}'
        || ('\u{200E}'..='\u{200F}').contains(&c)
        || ('\u{202A}'..='\u{202E}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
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
            let dec = super::headers_meta::decode_header_value(val);
            if let Some(clean) = clean_filename(&dec) { plain_name = Some(clean); }
        }
    }
    ext_name.or(plain_name)
}

/// Captures an unrecognized subscription/custom header into `extra` (capped at 32 entries),
/// filtering out generic HTTP/CDN/web security noise headers.
pub fn upsert_extra_header(extra: &mut Vec<(String, String)>, name: &str, val: &str) {
    let key = name.to_ascii_lowercase();
    if key.len() > 128 || key.chars().any(is_unsafe_text_char)
        || is_noise_header(&key) || !EXTRA_PREFIXES.iter().any(|p| key.starts_with(p))
    {
        return;
    }
    let decoded = super::headers_meta::decode_header_value(val);
    let cleaned = decoded.trim();
    if cleaned.is_empty() || cleaned.len() > MAX_EXTRA_VALUE_LEN { return; }
    if let Some((_, slot)) = extra.iter_mut().find(|(k, _)| k == &key) { *slot = cleaned.to_owned(); }
    else if extra.len() < MAX_EXTRA_HEADERS { extra.push((key, cleaned.to_owned())); }
}

#[inline]
fn is_noise_header(key: &str) -> bool {
    key.starts_with("x-amz-") || key.starts_with("x-cf-") || NOISE_HEADERS.contains(&key)
}

fn split_semi_unquoted(s: &str) -> Vec<&str> {
    let (mut out, mut in_quotes, mut start) = (Vec::new(), false, 0);
    for (i, b) in s.bytes().enumerate() {
        if b == b'"' { in_quotes = !in_quotes; }
        else if b == b';' && !in_quotes { out.push(&s[start..i]); start = i + 1; }
    }
    out.push(&s[start..]);
    out
}

#[inline]
fn unquote_cd(val: &str) -> &str {
    val.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(val)
}

fn clean_filename(raw: &str) -> Option<String> {
    let mut s: String = raw
        .chars()
        .filter(|&c| !is_unsafe_text_char(c) && c != '/' && c != '\\')
        .collect();
    while s.contains("..") {
        s = s.replace("..", "");
    }
    let t = s.trim();
    (!t.is_empty() && t != "." && t.len() <= MAX_FILENAME_LEN).then(|| t.to_owned())
}
