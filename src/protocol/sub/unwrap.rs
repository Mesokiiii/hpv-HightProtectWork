//! Deep-link wrapper unwrapping and bounded HTML redirector subscription extraction.

use crate::protocol::sub::headers_meta::sanitize_theme_url;
use crate::protocol::uri::percent_decode;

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
/// Returns the inner `https://`/`http://` URL if valid, otherwise `raw.trim().to_owned()`.
pub fn unwrap_subscription_input_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(rest) = strip_any_ascii_ci_prefix(trimmed, DEEP_LINK_PREFIXES) else {
        return trimmed.to_owned();
    };
    let candidate = if starts_with_ascii_ci(rest.as_bytes(), b"https%3a")
        || starts_with_ascii_ci(rest.as_bytes(), b"http%3a")
    {
        percent_decode(rest)
    } else {
        rest.to_owned()
    };
    let cand = candidate.trim();
    if starts_with_ascii_ci(cand.as_bytes(), b"https://")
        || starts_with_ascii_ci(cand.as_bytes(), b"http://")
    {
        cand.to_owned()
    } else {
        trimmed.to_owned()
    }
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
            let raw_url = &text[url_start..url_start + end];
            let unescaped = raw_url.replace("&amp;", "&");
            if let Some(clean) = sanitize_theme_url(&unescaped) {
                return Some(clean);
            }
            offset = hit + prefix.len();
        }
    }
    None
}

#[inline]
fn starts_with_ascii_ci(hay: &[u8], prefix_lower: &[u8]) -> bool {
    hay.len() >= prefix_lower.len() && hay[..prefix_lower.len()].eq_ignore_ascii_case(prefix_lower)
}

fn strip_any_ascii_ci_prefix<'a>(s: &'a str, prefixes: &[&[u8]]) -> Option<&'a str> {
    let b = s.as_bytes();
    prefixes
        .iter()
        .find(|&&p| starts_with_ascii_ci(b, p))
        .map(|&p| &s[p.len()..])
}

fn find_ascii_ci(hay: &[u8], needle_lower: &[u8]) -> Option<usize> {
    hay.windows(needle_lower.len())
        .position(|w| w.eq_ignore_ascii_case(needle_lower))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwraps_deep_links_and_percent_encoded_inner_urls() {
        assert_eq!(
            unwrap_subscription_input_url("  HAPP://ADD/https://sub.example/v1?a=1 "),
            "https://sub.example/v1?a=1"
        );
        assert_eq!(
            unwrap_subscription_input_url("v2raytun://import/https%3A%2F%2Fsub.example%2Ffeed%3Fk%3D2"),
            "https://sub.example/feed?k=2"
        );
        assert_eq!(
            unwrap_subscription_input_url("hiddify://import/http%3a%2f%2f127.0.0.1:8080/sub"),
            "http://127.0.0.1:8080/sub"
        );
        assert_eq!(
            unwrap_subscription_input_url("newhpw://add/https://mirror.example/s"),
            "https://mirror.example/s"
        );
        assert_eq!(
            unwrap_subscription_input_url("happ://add/javascript:alert(1)"),
            "happ://add/javascript:alert(1)"
        );
    }

    #[test]
    fn extracts_html_redirector_and_enforces_safety_limits() {
        let html = b"<!DOCTYPE html><html><body><script>const p='happ://add/https://';\
            location='happ://add/https://sub.example/tok?a=1&amp;b=2';</script></body></html>";
        assert_eq!(
            extract_html_redirector_sub_url(html).as_deref(),
            Some("https://sub.example/tok?a=1&b=2")
        );
        let plain = b"happ://add/https://sub.example/not-html";
        assert_eq!(extract_html_redirector_sub_url(plain), None);
        let unsafe_at = b"<html><a href=\"happ://add/https://u@evil.example/sub\"></a></html>";
        assert_eq!(extract_html_redirector_sub_url(unsafe_at), None);
        let mut oversized = b"<!doctype html><html><a href=\"happ://add/https://ok.example/s\">".to_vec();
        oversized.resize(MAX_HTML_REDIRECTOR_BYTES + 1, b' ');
        assert_eq!(extract_html_redirector_sub_url(&oversized), None);
    }
}
