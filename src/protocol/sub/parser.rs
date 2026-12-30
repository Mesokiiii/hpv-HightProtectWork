//! Auto-detecting subscription body parser (Xray JSON, Base64, or plain URIs).

use crate::protocol::schemes::parse_proxy_uri;
use crate::protocol::sub::json_sub::try_parse_json_subscription;
use crate::protocol::uri::{decode_base64_bytes, zeroize_bytes, ServerProfile};

/// Maximum number of proxy profiles returned from a URI subscription body.
pub const MAX_URI_PROFILES: usize = 1024;

/// Parses a subscription response body (Base64-encoded OR plain newline-separated URIs),
/// skipping blank lines, comments (`#`, `//`), and malformed entries gracefully.
pub fn parse_subscription_body(raw: &[u8]) -> Vec<ServerProfile> {
    parse_subscription_body_stats(raw).0
}

/// Like [`parse_subscription_body`], also returning the number of skipped invalid entries.
pub fn parse_subscription_body_stats(raw: &[u8]) -> (Vec<ServerProfile>, usize) {
    let cleaned = clean_subscription_bytes(raw);
    if cleaned.is_empty() {
        return (Vec::new(), 0);
    }

    if starts_like_json(cleaned) {
        if let Ok(text) = core::str::from_utf8(cleaned) {
            if let Some((profs, skipped)) = try_parse_json_subscription(text) {
                if !profs.is_empty() || skipped > 0 {
                    return (profs, skipped);
                }
            }
        }
    }

    if contains_scheme_sep(cleaned) {
        if let Ok(text) = core::str::from_utf8(cleaned) {
            let (profiles, skipped) = parse_uri_lines(text);
            if !profiles.is_empty() {
                return (profiles, skipped);
            }
        }
    }

    if let Ok(mut decoded) = decode_base64_bytes(cleaned) {
        let dec_clean = clean_subscription_bytes(&decoded);
        let result = core::str::from_utf8(dec_clean)
            .map(parse_decoded_text)
            .unwrap_or_else(|_| (Vec::new(), 0));
        zeroize_bytes(&mut decoded);
        return result;
    }

    match core::str::from_utf8(cleaned) {
        Ok(text) => parse_uri_lines(text),
        Err(_) => (Vec::new(), 0),
    }
}

fn parse_decoded_text(text: &str) -> (Vec<ServerProfile>, usize) {
    if starts_like_json(text.as_bytes()) {
        if let Some((profs, skipped)) = try_parse_json_subscription(text) {
            if !profs.is_empty() || skipped > 0 {
                return (profs, skipped);
            }
        }
    }
    parse_uri_lines(text)
}

fn parse_uri_lines(text: &str) -> (Vec<ServerProfile>, usize) {
    let mut profiles = Vec::new();
    let mut skipped = 0usize;

    for raw_line in text.split(['\n', '\r']) {
        let line = raw_line.trim().trim_start_matches('\u{FEFF}').trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if profiles.len() >= MAX_URI_PROFILES {
            skipped += 1;
            continue;
        }
        match parse_proxy_uri(line) {
            Ok(p) => profiles.push(p),
            Err(_) => skipped += 1,
        }
    }
    (profiles, skipped)
}

#[inline]
fn clean_subscription_bytes(mut raw: &[u8]) -> &[u8] {
    loop {
        let trimmed = trim_ascii_bytes(strip_utf8_bom(raw));
        if trimmed.len() == raw.len() {
            return trimmed;
        }
        raw = trimmed;
    }
}

#[inline]
fn strip_utf8_bom(raw: &[u8]) -> &[u8] {
    raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw)
}

#[inline]
fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[inline]
fn starts_like_json(data: &[u8]) -> bool {
    matches!(data.first(), Some(b'[' | b'{'))
}

#[inline]
fn contains_scheme_sep(data: &[u8]) -> bool {
    data.windows(3).any(|w| w == b"://")
}
