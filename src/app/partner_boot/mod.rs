//! Co-branded `partner_bootstrap.json` loader and Ed25519 canonical verifier.
//! Strictly isolated from `UpdateTrustAnchor`.

mod codec;

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use self::codec::{
    canonical_payload, decode_key_or_sig, opt_clean_text, opt_sanitized, opt_str,
    parse_policy_field, sanitize_accent_hex,
};
use crate::crypto::signatures::ed25519::{Ed25519Public, Ed25519Secret, Ed25519Sig};
use crate::ipc::wire::json_mini::{parse_json, JsonVal};
use crate::protocol::sub::headers_meta::{sanitize_info_url, sanitize_provider_id, sanitize_theme_url};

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

/// Parses and verifies `partner_bootstrap.json`, rejecting unendorsed configs when required.
pub fn parse_and_verify_bootstrap_with_endorsement(raw: &[u8], require_endorsement: bool) -> Result<PartnerBootstrap, String> {
    let boot = parse_and_verify_bootstrap(raw)?;
    if require_endorsement && !boot.verified_endorsement {
        return Err("bootstrap endorsement verification is required but missing".into());
    }
    Ok(boot)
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
