//! Deep-link wrapper unwrapping and bounded HTML redirector subscription extraction.

use crate::protocol::sub::headers_meta::sanitize_theme_url;
use crate::protocol::sub::ssrf_guard::{is_public_host_literal, validate_public_https_url};
use crate::protocol::sub::url::parse_http_url;
use crate::protocol::uri::percent_decode_strict;

/// Maximum HTML body size scanned for deep-link redirector subscription URLs (64 KiB).
pub const MAX_HTML_REDIRECTOR_BYTES: usize = 64 * 1024;

const DEEP_LINK_PREFIXES: &[&[u8]] = &[
    b"happ://add/",
    b"newhpw://add/",
    b"v2raytun://import/",
    b"hiddify://import/",
];

const HTML_REDIRECTOR_PREFIXES: &[&[u8]] = &[
    b"happ://add/https://",
    b"newhpw://add/https://",
    b"v2raytun://import/https://",
    b"hiddify://import/https://",
];

/// Unwraps `happ://add/`, `newhpw://add/`, `v2raytun://import/`, or `hiddify://import/`
/// deep-link wrappers (including percent-encoded inner `https%3a`/`http%3a` URLs).
/// Rejects unwrapped loopback/private/internal URLs by returning `raw.trim().to_owned()`.
pub fn unwrap_subscription_input_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(rest) = strip_any_ascii_ci_prefix(trimmed, DEEP_LINK_PREFIXES) else {
        return trimmed.to_owned();
    };
    let candidate = if starts_with_ascii_ci(rest.as_bytes(), b"https%3a")
        || starts_with_ascii_ci(rest.as_bytes(), b"http%3a")
    {
        match percent_decode_strict(rest) {
            Ok(s) => s,
            Err(_) => return trimmed.to_owned(),
        }
    } else {
        rest.to_owned()
    };
    let cand = candidate.trim();
    if starts_with_ascii_ci(cand.as_bytes(), b"https://") {
        if validate_public_https_url(cand).is_ok() {
            return cand.to_owned();
        }
        return trimmed.to_owned();
    }
    if starts_with_ascii_ci(cand.as_bytes(), b"http://") {
        if parse_http_url(cand).is_ok_and(|p| is_public_host_literal(&p.host)) {
            return cand.to_owned();
        }
        return trimmed.to_owned();
    }
    trimmed.to_owned()
}

/// Extracts a sanitized `https://` subscription URL embedded inside a small (`<= 64 KiB`)
/// HTML redirector page via a supported deep-link wrapper.
pub fn extract_html_redirector_sub_url(body: &[u8]) -> Option<String> {
    if body.is_empty() || body.len() > MAX_HTML_REDIRECTOR_BYTES {
        return None;
    }
    let text = core::str::from_utf8(body).ok()?;
    let bytes = text.as_bytes();
    if find_ascii_ci(bytes, b"<html").is_none() && find_ascii_ci(bytes, b"<!doctype").is_none() {
        return None;
    }
    for &prefix in HTML_REDIRECTOR_PREFIXES {
        let mut offset = 0usize;
        while let Some(rel) = find_ascii_ci(&bytes[offset..], prefix) {
            let hit = offset + rel;
            let url_start = hit + prefix.len() - b"https://".len();
            let tail = &bytes[url_start..];
            let end = tail
                .iter()
                .position(|&b| {
                    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\r' | b'\n')
                })
                .unwrap_or(tail.len());
            let unescaped = unescape_html_amp(&text[url_start..url_start + end]);
            if let Some(clean) = sanitize_theme_url(&unescaped) {
                return Some(clean);
            }
            offset = hit + prefix.len();
        }
    }
    None
}

fn unescape_html_amp(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let matched = if tail.len() >= 5 && tail[..5].eq_ignore_ascii_case("&amp;") {
            Some(5)
        } else if let Some(semi) = tail.get(1..tail.len().min(10)).and_then(|s| s.find(';')) {
            let ent = &tail[1..1 + semi];
            let is_dec = ent.strip_prefix('#').is_some_and(|d| {
                !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) && d.trim_start_matches('0') == "38"
            });
            let is_hex = ent.strip_prefix('#').and_then(|d| {
                d.strip_prefix('x').or_else(|| d.strip_prefix('X'))
            }).is_some_and(|h| {
                !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()) && h.trim_start_matches('0').eq_ignore_ascii_case("26")
            });
            (is_dec || is_hex).then_some(semi + 2)
        } else {
            None
        };
        if let Some(step) = matched {
            out.push('&');
            rest = &tail[step..];
        } else {
            out.push('&');
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    out
}

#[inline]
fn starts_with_ascii_ci(hay: &[u8], prefix_lower: &[u8]) -> bool {
    hay.len() >= prefix_lower.len() && hay[..prefix_lower.len()].eq_ignore_ascii_case(prefix_lower)
}

fn strip_any_ascii_ci_prefix<'a>(s: &'a str, prefixes: &[&[u8]]) -> Option<&'a str> {
    let b = s.as_bytes();
    prefixes.iter().find(|&&p| starts_with_ascii_ci(b, p)).map(|&p| &s[p.len()..])
}

fn find_ascii_ci(hay: &[u8], needle_lower: &[u8]) -> Option<usize> {
    hay.windows(needle_lower.len()).position(|w| w.eq_ignore_ascii_case(needle_lower))
}

#[cfg(test)]
#[path = "unwrap_tests.rs"]
mod tests;
