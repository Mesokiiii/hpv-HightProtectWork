//! Co-branded `partner_bootstrap.json` loader and Ed25519 canonical verifier.
//! Strictly isolated from `UpdateTrustAnchor`.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use crate::crypto::signatures::ed25519::{Ed25519Public, Ed25519Secret, Ed25519Sig};
use crate::ipc::wire::json_mini::{parse_json, JsonVal};
use crate::protocol::partner::PolicyFlags;
use crate::protocol::sub::headers_meta::{sanitize_info_url, sanitize_provider_id, sanitize_theme_url};
use crate::protocol::sub::meta::POLICY_SERVER_MASK;
use crate::protocol::uri::decode_base64_flexible;

/// Hard upper bound for `partner_bootstrap.json` file size (8 KiB).
pub const MAX_BOOTSTRAP_BYTES: usize = 8192;
const BOOTSTRAP_FILENAME: &str = "partner_bootstrap.json";

/// Verified co-branded partner bootstrap configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartnerBootstrap {
    pub provider_id: String,
    pub brand_name: String,
    pub brand_tagline: String,
    pub provider_pk: [u8; 32],
    pub manifest_url: Option<String>,
    pub telegram_bot_url: Option<String>,
    pub preseeded_crypt1: Option<String>,
    pub default_policy: u64,
    pub accent_hex: Option<String>,
    pub support_url: Option<String>,
    pub renew_url: Option<String>,
    pub issued_at: u64,
    pub verified_endorsement: bool,
}

/// Borrowed security-critical bootstrap fields covered by the canonical `partner_sig` transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapSignInput<'a> {
    pub provider_id: &'a str,
    pub brand_name: &'a str,
    pub brand_tagline: &'a str,
    pub provider_pk: &'a [u8; 32],
    pub manifest_url: Option<&'a str>,
    pub telegram_bot_url: Option<&'a str>,
    pub preseeded_crypt1: Option<&'a str>,
    pub default_policy: u64,
    pub accent_hex: Option<&'a str>,
    pub support_url: Option<&'a str>,
    pub renew_url: Option<&'a str>,
    pub issued_at: u64,
}

/// Signs the length-prefixed canonical transcript covering all security-critical bootstrap fields.
pub fn sign_bootstrap_canonical(input: &BootstrapSignInput<'_>, sk: &Ed25519Secret) -> [u8; 64] {
    sk.sign(&canonical_payload(input)).0
}

/// Parses and cryptographically verifies a `partner_bootstrap.json` document.
pub fn parse_and_verify_bootstrap(raw: &[u8]) -> Result<PartnerBootstrap, String> {
    if raw.is_empty() || raw.len() > MAX_BOOTSTRAP_BYTES { return Err("bootstrap size out of bounds".into()); }
    let text = core::str::from_utf8(raw).map_err(|_| "bootstrap is not valid UTF-8".to_owned())?;
    let root = parse_json(text).map_err(|e| format!("bootstrap JSON error: {e}"))?;
    let provider_id = opt_str(&root, "provider_id").and_then(sanitize_provider_id)
        .ok_or_else(|| "invalid or missing provider_id".to_owned())?;
    let brand_name = opt_clean_text(&root, "brand_name", 64)?.ok_or_else(|| "missing or empty brand_name".to_owned())?;
    let brand_tagline = opt_clean_text(&root, "brand_tagline", 128)?.unwrap_or_default();
    let issued_at = root.get("issued_at").and_then(JsonVal::as_i64).and_then(|n| u64::try_from(n).ok())
        .ok_or_else(|| "invalid or missing issued_at".to_owned())?;
    let provider_pk = opt_str(&root, "provider_ed25519_pk").and_then(decode_key_or_sig::<32>)
        .ok_or_else(|| "invalid or missing provider_ed25519_pk".to_owned())?;
    let partner_sig = opt_str(&root, "partner_sig").and_then(decode_key_or_sig::<64>)
        .ok_or_else(|| "invalid or missing partner_sig".to_owned())?;
    let manifest_url = opt_sanitized(&root, "manifest_url", sanitize_theme_url)?;
    let telegram_bot_url = opt_sanitized(&root, "telegram_bot_url", |u| sanitize_info_url(u, false).filter(|s| s.starts_with("https://") || s.starts_with("tg://")))?;
    let (preseeded_crypt1, default_policy) = (opt_clean_text(&root, "preseeded_crypt1", 4096)?, parse_policy_field(&root)?);
    let accent_hex = opt_sanitized(&root, "accent_hex", sanitize_accent_hex)?;
    let support_url = opt_sanitized(&root, "support_url", |u| sanitize_info_url(u, true))?;
    let renew_url = opt_sanitized(&root, "renew_url", |u| sanitize_info_url(u, false))?;
    let sign_in = BootstrapSignInput {
        provider_id: &provider_id, brand_name: &brand_name, brand_tagline: &brand_tagline, provider_pk: &provider_pk,
        manifest_url: manifest_url.as_deref(), telegram_bot_url: telegram_bot_url.as_deref(), preseeded_crypt1: preseeded_crypt1.as_deref(),
        default_policy, accent_hex: accent_hex.as_deref(), support_url: support_url.as_deref(), renew_url: renew_url.as_deref(), issued_at,
    };
    if !Ed25519Public(provider_pk).verify(&canonical_payload(&sign_in), &Ed25519Sig(partner_sig)) { return Err("bootstrap partner_sig verification failed".into()); }
    Ok(PartnerBootstrap {
        provider_id, brand_name, brand_tagline, provider_pk, manifest_url, telegram_bot_url,
        preseeded_crypt1, default_policy, accent_hex, support_url, renew_url, issued_at, verified_endorsement: false,
    })
}

/// Symlink-safe, bounded loader for `<exe_dir>/partner_bootstrap.json`.
pub fn load_adjacent_bootstrap(exe_dir: &Path) -> Option<PartnerBootstrap> {
    let dm = fs::symlink_metadata(exe_dir).ok()?;
    if dm.file_type().is_symlink() || !dm.is_dir() { return None; }
    let path = exe_dir.join(BOOTSTRAP_FILENAME);
    let fm = fs::symlink_metadata(&path).ok()?;
    if fm.file_type().is_symlink() || !fm.is_file() || fm.len() > MAX_BOOTSTRAP_BYTES as u64 { return None; }
    let (cd, cp) = (fs::canonicalize(exe_dir).ok()?, fs::canonicalize(&path).ok()?);
    if !cp.starts_with(&cd) { return None; }
    let mut buf = Vec::new();
    File::open(&cp).ok()?.take((MAX_BOOTSTRAP_BYTES as u64) + 1).read_to_end(&mut buf).ok()?;
    (buf.len() <= MAX_BOOTSTRAP_BYTES).then(|| parse_and_verify_bootstrap(&buf).ok()).flatten()
}

fn push_lb(dst: &mut Vec<u8>, b: &[u8]) { dst.extend_from_slice(&(b.len() as u32).to_le_bytes()); dst.extend_from_slice(b); }
fn push_opt(dst: &mut Vec<u8>, v: Option<&str>) { if let Some(s) = v { dst.push(1); push_lb(dst, s.as_bytes()); } else { dst.push(0); } }
fn canonical_payload(i: &BootstrapSignInput<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"NHPW-BOOTSTRAP-V2\0");
    push_lb(&mut out, i.provider_id.as_bytes()); push_lb(&mut out, i.brand_name.as_bytes()); push_lb(&mut out, i.brand_tagline.as_bytes());
    out.extend_from_slice(i.provider_pk);
    push_opt(&mut out, i.manifest_url); push_opt(&mut out, i.telegram_bot_url); push_opt(&mut out, i.preseeded_crypt1);
    out.extend_from_slice(&(i.default_policy & POLICY_SERVER_MASK).to_le_bytes());
    let accent_up = i.accent_hex.map(str::to_ascii_uppercase);
    push_opt(&mut out, accent_up.as_deref()); push_opt(&mut out, i.support_url); push_opt(&mut out, i.renew_url);
    out.extend_from_slice(&i.issued_at.to_le_bytes()); out
}
fn opt_str<'a>(root: &'a JsonVal, key: &str) -> Option<&'a str> { root.get(key).and_then(JsonVal::as_str).map(str::trim).filter(|s| !s.is_empty()) }
fn opt_sanitized(root: &JsonVal, key: &str, f: fn(&str) -> Option<String>) -> Result<Option<String>, String> {
    opt_str(root, key).map(|s| f(s).ok_or_else(|| format!("invalid {key}"))).transpose()
}
fn opt_clean_text(root: &JsonVal, key: &str, max_len: usize) -> Result<Option<String>, String> {
    let Some(s) = opt_str(root, key) else { return Ok(None); };
    if s.len() > max_len || s.bytes().any(|b| b.is_ascii_control()) { Err(format!("invalid {key}")) } else { Ok(Some(s.to_owned())) }
}
fn parse_policy_field(root: &JsonVal) -> Result<u64, String> {
    match root.get("default_policy") {
        None | Some(JsonVal::Null) => Ok(0),
        Some(JsonVal::Int(n)) => u64::try_from(*n).map(|v| v & POLICY_SERVER_MASK).map_err(|_| "negative default_policy".into()),
        Some(JsonVal::Str(s)) => PolicyFlags::parse_provider_csv(s).map(|p| p.0),
        Some(_) => Err("invalid default_policy".into()),
    }
}
fn sanitize_accent_hex(raw: &str) -> Option<String> {
    let b = raw.as_bytes(); (b.len() == 7 && b[0] == b'#' && b[1..].iter().all(u8::is_ascii_hexdigit)).then(|| raw.to_ascii_uppercase())
}
fn decode_key_or_sig<const N: usize>(raw: &str) -> Option<[u8; N]> {
    let s = raw.trim();
    let body = if s.len() > 8 && s.as_bytes()[..8].eq_ignore_ascii_case(b"ed25519:") { s[8..].trim() } else { s };
    if body.len() == N * 2 && body.bytes().all(|c| c.is_ascii_hexdigit()) {
        let mut out = [0u8; N]; for i in 0..N { out[i] = u8::from_str_radix(&body[i * 2..i * 2 + 2], 16).ok()?; } return Some(out);
    }
    decode_base64_flexible(body).ok()?.try_into().ok()
}
