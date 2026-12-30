//! Single-pass secret redaction and redacted support diagnostic builder.

use std::net::Ipv6Addr;

use crate::os::net::tun_os::{has_wintun_dll, is_process_elevated};

const REDACTED: &str = "[REDACTED]";

/// Strips literal `secrets` (longest-first), UUIDs (`8-4-4-4-12`), IPv6, and IPv4 addresses
/// in a single byte pass without re-scanning replacements.
pub fn redact_sensitive_text(raw: &str, secrets: &[&str]) -> String {
    if raw.is_empty() { return String::new(); }
    let mut sorted: Vec<&[u8]> = secrets.iter().map(|s| s.as_bytes()).filter(|s| !s.is_empty()).collect();
    sorted.sort_unstable_by(|a, b| b.len().cmp(&a.len()));
    let b = raw.as_bytes();
    let (mut out, mut i, mut last) = (String::with_capacity(raw.len()), 0usize, 0usize);
    while i < b.len() {
        if (b[i] & 0xC0) == 0x80 {
            i += 1;
            continue;
        }
        if let Some(sec) = sorted.iter().copied().find(|s| b[i..].starts_with(s)) {
            out.push_str(&raw[last..i]); out.push_str(REDACTED); i += sec.len(); last = i;
        } else if is_uuid_at(b, i) {
            out.push_str(&raw[last..i]); out.push_str(REDACTED); i += 36; last = i;
        } else if let Some(len) = match_ipv6_at(b, i) {
            out.push_str(&raw[last..i]); out.push_str(REDACTED); i += len; last = i;
        } else if let Some(len) = match_ipv4_at(b, i) {
            out.push_str(&raw[last..i]); out.push_str(REDACTED); i += len; last = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&raw[last..]);
    out
}

/// Builds a redacted diagnostic report without UUIDs, keys, URIs, or raw IPv4 addresses.
pub fn build_zero_secret_diagnostic(
    app_ver: &str, connected: bool, tun_mode: bool, kill_switch: bool,
    profile_count: usize, sub_count: usize, last_msg: &str,
) -> String {
    let wintun = std::env::current_exe()
        .ok()
        .map_or("unknown", |exe| if has_wintun_dll(&exe) { "present" } else { "missing" });
    let elevated = if is_process_elevated() { "yes" } else { "no" };
    let state = if connected { "connected" } else { "disconnected" };
    let mode = if tun_mode { "TUN" } else { "System Proxy" };
    let ks = if kill_switch { "armed" } else { "disarmed" };
    let clean = redact_sensitive_text(&redact_uris(last_msg), &[]);
    let msg = if clean.trim().is_empty() { "none" } else { clean.trim() };

    format!(
        "=== new_hpw Diagnostic Report ===\nVersion: {app_ver}\nOS: {} ({})\nState: {state}\n\
         Mode: {mode}\nKill Switch: {ks}\nWintun: {wintun}\nElevated: {elevated}\n\
         Profiles: {profile_count} | Subscriptions: {sub_count}\nStatus: {msg}",
        std::env::consts::OS, std::env::consts::ARCH
    )
}

/// Redacts `scheme://...` URIs (e.g., `vless://`, `https://`) in a single byte scan.
pub fn redact_uris(input: &str) -> String {
    let b = input.as_bytes();
    let (mut out, mut i, mut last) = (String::with_capacity(input.len()), 0usize, 0usize);
    while i + 3 <= b.len() {
        if &b[i..i + 3] == b"://" {
            let mut start = i;
            while start > last && (b[start - 1].is_ascii_alphanumeric() || matches!(b[start - 1], b'+' | b'-' | b'.')) {
                start -= 1;
            }
            if start < i {
                let mut end = i + 3;
                while end < b.len() && !b[end].is_ascii_whitespace() && !matches!(b[end], b'"' | b'\'' | b')' | b']' | b'>' | b',' | b';') {
                    end += 1;
                }
                out.push_str(&input[last..start]); out.push_str(REDACTED); i = end; last = end;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&input[last..]);
    out
}

#[inline]
fn is_uuid_at(b: &[u8], i: usize) -> bool {
    if i + 36 > b.len()
        || (i > 0 && b[i - 1].is_ascii_hexdigit())
        || (i + 36 < b.len() && b[i + 36].is_ascii_hexdigit())
    { return false; }
    (0..36).all(|o| if matches!(o, 8 | 13 | 18 | 23) { b[i + o] == b'-' } else { b[i + o].is_ascii_hexdigit() })
}

#[inline]
fn match_ipv6_at(b: &[u8], i: usize) -> Option<usize> {
    if !(b[i].is_ascii_hexdigit() || b[i] == b':') { return None; }
    if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_' || b[i - 1] == b':') { return None; }
    let mut end = i;
    while end < b.len() && (b[end].is_ascii_hexdigit() || matches!(b[end], b':' | b'.')) { end += 1; }
    if end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'_') { return None; }
    let mut cand = &b[i..end];
    while cand.ends_with(b".") || (cand.ends_with(b":") && !cand.ends_with(b"::")) {
        cand = &cand[..cand.len() - 1];
    }
    if cand.len() < 3 || !cand.contains(&b':') || cand == b"::" { return None; }
    let s = core::str::from_utf8(cand).ok()?;
    s.parse::<Ipv6Addr>().ok().map(|_| cand.len())
}

#[inline]
fn match_ipv4_at(b: &[u8], i: usize) -> Option<usize> {
    if !b[i].is_ascii_digit() || (i > 0 && (b[i - 1].is_ascii_digit() || b[i - 1] == b'.')) { return None; }
    let mut pos = i;
    for oct in 0..4 {
        let (mut val, mut digits) = (0u16, 0usize);
        while pos < b.len() && b[pos].is_ascii_digit() {
            if digits == 3 { return None; }
            val = val * 10 + (b[pos] - b'0') as u16;
            pos += 1; digits += 1;
        }
        if digits == 0 || val > 255 { return None; }
        if oct < 3 { if pos >= b.len() || b[pos] != b'.' { return None; } pos += 1; }
    }
    if pos < b.len() && (b[pos].is_ascii_digit() || b[pos] == b'.') { return None; }
    Some(pos - i)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redacts_secrets_uuids_ipv4_and_diagnostic_uris() {
        let raw = "Ошибка: dial 203.0.113.42:443 id=11111111-2222-3333-4444-555555555555 sni=secret.vpn.test";
        let out = redact_sensitive_text(raw, &["secret.vpn.test"]);
        assert_eq!(out, "Ошибка: dial [REDACTED]:443 id=[REDACTED] sni=[REDACTED]");
        let rep = build_zero_secret_diagnostic(
            "1.0.0", true, false, true, 5, 2,
            "failed https://sub.example.com/tok_secret 198.51.100.7 aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        );
        assert!(rep.contains("=== new_hpw Diagnostic Report ===") && rep.contains("Kill Switch: armed"));
        assert!(!rep.contains("tok_secret") && !rep.contains("198.51.100.7") && !rep.contains("aaaaaaaa-bbbb"));
        let no_blowup = redact_sensitive_text("tok E", &["tok", "REDACTED", "E"]);
        assert_eq!(no_blowup, "[REDACTED] [REDACTED]");
        let v6 = redact_sensitive_text("dial [2001:db8::1]:443 mapped=::ffff:198.51.100.7 std::fmt", &[]);
        assert_eq!(v6, "dial [[REDACTED]]:443 mapped=[REDACTED] std::fmt");
        assert_eq!(redact_uris("a=https://x.test/tok,b=vless://u@h:443;ok"), "a=[REDACTED],b=[REDACTED];ok");
    }
}
