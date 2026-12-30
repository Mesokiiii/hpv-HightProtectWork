//! `X-HPW-*` partner subscription headers and typed HWID quota parsers.

use crate::protocol::uri::decode_base64_flexible;

use super::headers_meta::{
    parse_bool_header, sanitize_info_url, sanitize_provider_id, sanitize_theme_url,
};
use super::meta::{
    SubscriptionMeta, POLICY_HIDE_SETTINGS, POLICY_HWID_REQUIRED, POLICY_SERVER_MASK,
    POLICY_UPDATE_ALWAYS,
};

const MAX_MIRRORS: usize = 4;

/// Applies a recognized `x-hpw-*` or typed `x-hwid-*` header onto `meta`.
/// Returns `true` if the header name was recognized and consumed.
pub(super) fn apply_hpw_header(meta: &mut SubscriptionMeta, key_lower: &str, val: &str) -> bool {
    match key_lower {
        "x-hpw-provider-pubkey" => if let Some(pk) = parse_ed25519_pk(val) { meta.provider_pubkey = Some(pk); },
        "x-hpw-policy" => if let Some(bits) = parse_policy_u64(val) {
            let masked = bits & POLICY_SERVER_MASK;
            meta.policy_flags |= masked;
            meta.hide_settings |= (masked & POLICY_HIDE_SETTINGS) != 0;
            meta.update_always |= (masked & POLICY_UPDATE_ALWAYS) != 0;
            meta.hwid_required |= (masked & POLICY_HWID_REQUIRED) != 0;
            meta.sync_legacy_policy_bits();
        },
        "x-hpw-mirrors" => {
            for part in val.split(',') {
                if meta.mirrors.len() >= MAX_MIRRORS { break; }
                if let Some(url) = sanitize_theme_url(part) {
                    if !meta.mirrors.contains(&url) { meta.mirrors.push(url); }
                }
            }
        }
        "x-hpw-theme-hash" => if let Some(h) = parse_blake3_hash(val) { meta.theme_blake3 = Some(h); },
        "x-hpw-routing-hash" => if let Some(h) = parse_blake3_hash(val) { meta.routing_blake3 = Some(h); },
        "x-hpw-manifest-url" => if let Some(u) = sanitize_theme_url(val) { meta.manifest_url = Some(u); },
        "x-hpw-body-sig" => if let Some(sig) = parse_ed25519_sig(val) { meta.body_sig = Some(sig); },
        "x-hpw-hwid-reset-url" => if let Some(u) = sanitize_https_or_tg_url(val) { meta.hwid_reset_url = Some(u); },
        "x-hpw-sub-id" => if let Some(id) = sanitize_provider_id(val) { meta.stable_sub_id = Some(id); },
        "x-hwid-active" | "x-hpw-hwid-used" => {
            apply_hwid_quota(&mut meta.hwid_active, &mut meta.hwid_required, &mut meta.policy_flags, val);
        }
        "x-hwid-limit" | "x-hpw-hwid-limit" => {
            apply_hwid_quota(&mut meta.hwid_limit, &mut meta.hwid_required, &mut meta.policy_flags, val);
        }
        _ => return false,
    }
    true
}

fn apply_hwid_quota(slot: &mut Option<u16>, required: &mut bool, policy: &mut u64, val: &str) {
    if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = val.parse::<u16>() {
            *slot = Some(n);
            if n > 0 { *required = true; }
        }
    }
    if parse_bool_header(val) == Some(true) {
        *required = true;
    }
    if *required {
        *policy |= POLICY_HWID_REQUIRED;
    }
}

fn parse_policy_u64(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (!hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u64::from_str_radix(hex, 16).ok())
            .flatten()
    } else {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    }
}

fn parse_ed25519_pk(raw: &str) -> Option<[u8; 32]> {
    let s = raw.trim();
    if s.len() > 8 && s.as_bytes()[..8].eq_ignore_ascii_case(b"ed25519:") {
        return decode_base64_flexible(s[8..].trim()).ok()?.try_into().ok();
    }
    (s.len() == 64).then(|| decode_hex_fixed::<32>(s)).flatten()
}

fn parse_ed25519_sig(raw: &str) -> Option<[u8; 64]> {
    let s = raw.trim();
    if s.len() > 8 && s.as_bytes()[..8].eq_ignore_ascii_case(b"ed25519:") {
        return decode_base64_flexible(s[8..].trim()).ok()?.try_into().ok();
    }
    None
}

fn parse_blake3_hash(raw: &str) -> Option<[u8; 32]> {
    let s = raw.trim();
    (s.len() > 7 && s.as_bytes()[..7].eq_ignore_ascii_case(b"blake3:"))
        .then(|| decode_hex_fixed::<32>(s[7..].trim()))
        .flatten()
}

fn sanitize_https_or_tg_url(raw: &str) -> Option<String> {
    let u = sanitize_info_url(raw, false)?;
    (u.starts_with("https://") || u.starts_with("tg://")).then_some(u)
}

fn decode_hex_fixed<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let b = hex.as_bytes();
    if b.len() != N * 2 { return None; }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = (hex_nibble(b[i * 2])? << 4) | hex_nibble(b[i * 2 + 1])?;
    }
    Some(out)
}

#[inline]
const fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
