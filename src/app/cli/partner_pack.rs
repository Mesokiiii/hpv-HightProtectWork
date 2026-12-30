//! Partner CLI artifact packers: `pack-theme`, `pack-routing`, and `build-bundle`.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::app::partner_boot::parse_and_verify_bootstrap;
use crate::app::theme::bundle::pack_signed_theme;
use crate::app::theme::quota::{MAX_ASSET_BYTES, MAX_CSS_BYTES};
use crate::crypto::hash::blake3::blake3_hash;
use crate::storage::store::route_bundle::{pack_signed_routes, parse_rules_json};

use super::hex_util::{read_regular_bounded, write_file_atomic};
use super::partner_ops::load_ed25519_key;
use super::zip_store::{write_store_zip_entries_checked, ZipEntry};

const MAX_BOOTSTRAP_BYTES: usize = 8192;
const MAX_BUNDLE_BIN_BYTES: usize = 256 * 1024 * 1024;

const BUNDLE_BINARIES: &[(&str, bool)] = &[
    ("hpw-ui.exe", true), ("hpwd.exe", true), ("hpw-tray.exe", true), ("new_hpw.exe", true), ("xray.exe", true),
    ("wintun.dll", false),
    ("hpw-ui", true), ("hpwd", true), ("hpw-tray", true), ("new_hpw", true), ("xray", true),
    ("geoip.dat", false), ("geosite.dat", false),
];

/// Packs `theme.css` and `assets/*` from `src_dir` into a signed `.hpwtheme` bundle.
pub(super) fn run_pack_theme(
    key_path: &Path, theme_id: &str, src_dir: &Path, out_path: &Path, json: bool,
) -> Result<String, String> {
    let sk = load_ed25519_key(key_path)?;
    let css_path = src_dir.join("theme.css");
    let css_bytes = read_regular_bounded(&css_path, MAX_CSS_BYTES)?;
    let raw_css = String::from_utf8(css_bytes).map_err(|_| format!("invalid UTF-8 in {}", css_path.display()))?;
    let mut assets = Vec::new();
    let assets_dir = src_dir.join("assets");
    if assets_dir.exists() {
        let dm = fs::symlink_metadata(&assets_dir).map_err(|e| format!("stat {}: {e}", assets_dir.display()))?;
        if dm.file_type().is_symlink() || !dm.is_dir() {
            return Err("assets/ must be a regular directory (symlinks forbidden)".into());
        }
        let mut ents: Vec<_> = fs::read_dir(&assets_dir).map_err(|e| format!("readdir {}: {e}", assets_dir.display()))?
            .collect::<Result<Vec<_>, _>>().map_err(|e| format!("readdir entry: {e}"))?;
        ents.sort_by_key(|e| e.file_name());
        for ent in ents {
            let p = ent.path();
            let meta = fs::symlink_metadata(&p).map_err(|e| format!("stat {}: {e}", p.display()))?;
            if meta.file_type().is_symlink() { return Err(format!("symlink asset rejected: {}", p.display())); }
            if !meta.is_file() { continue; }
            let name = ent.file_name().into_string().map_err(|_| "non-UTF-8 asset filename")?;
            assets.push((name, read_regular_bounded(&p, MAX_ASSET_BYTES)?));
        }
    }
    let (bundle, digest) = pack_signed_theme(theme_id, &raw_css, &assets, &sk)
        .map_err(|e| format!("pack-theme failed: {e}"))?;
    write_output(out_path, &bundle)?;
    let hash_hex = to_hex(&digest);
    let header = format!("X-HPW-Theme-Hash: blake3:{hash_hex}");
    Ok(if json {
        format!(
            "{{\"theme_id\":\"{}\",\"out_path\":\"{}\",\"bytes\":{},\"assets\":{},\"blake3\":\"{hash_hex}\",\"header\":\"{}\"}}\n",
            json_esc(theme_id), json_esc(&out_path.display().to_string()), bundle.len(), assets.len(), json_esc(&header)
        )
    } else {
        format!("Packed signed theme '{theme_id}' ({} bytes, {} asset(s)) -> {}\n{header}\n", bundle.len(), assets.len(), out_path.display())
    })
}

/// Parses JSON route rules from `in_path` and writes a signed `.hpwroute` bundle.
pub(super) fn run_pack_routing(
    key_path: &Path, in_path: &Path, out_path: &Path, json: bool,
) -> Result<String, String> {
    let sk = load_ed25519_key(key_path)?;
    let raw = fs::read_to_string(in_path).map_err(|e| format!("read {}: {e}", in_path.display()))?;
    let rules = parse_rules_json(&raw).map_err(|e| format!("parse routing rules: {e}"))?;
    let (bundle, digest) = pack_signed_routes(&rules, &sk).map_err(|e| format!("pack-routing failed: {e}"))?;
    write_output(out_path, &bundle)?;
    let hash_hex = to_hex(&digest);
    let header = format!("X-HPW-Routing-Hash: blake3:{hash_hex}");
    Ok(if json {
        format!(
            "{{\"out_path\":\"{}\",\"bytes\":{},\"rules\":{},\"blake3\":\"{hash_hex}\",\"header\":\"{}\"}}\n",
            json_esc(&out_path.display().to_string()), bundle.len(), rules.len(), json_esc(&header)
        )
    } else {
        format!("Packed signed routing bundle ({} rules, {} bytes) -> {}\n{header}\n", rules.len(), bundle.len(), out_path.display())
    })
}

/// Verifies `partner_bootstrap.json` and builds a portable co-branded ZIP with release binaries.
pub(super) fn run_build_bundle(
    bootstrap_path: &Path, release_dir: &Path, out_zip: &Path, json: bool,
) -> Result<String, String> {
    let boot_raw = read_regular_bounded(bootstrap_path, MAX_BOOTSTRAP_BYTES)?;
    let boot = parse_and_verify_bootstrap(&boot_raw)?;
    let mut owned: Vec<(String, Vec<u8>, bool)> = Vec::with_capacity(BUNDLE_BINARIES.len() + 1);
    for &(fname, exec) in BUNDLE_BINARIES {
        let p = release_dir.join(fname);
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        if meta.file_type().is_symlink() || !meta.is_file() { continue; }
        owned.push((fname.to_owned(), read_regular_bounded(&p, MAX_BUNDLE_BIN_BYTES)?, exec));
    }
    owned.push(("partner_bootstrap.json".to_owned(), boot_raw, false));
    let refs: Vec<ZipEntry<'_>> = owned.iter()
        .map(|(n, b, exec)| ZipEntry { name: n.as_str(), data: b.as_slice(), executable: *exec })
        .collect();
    let zip = write_store_zip_entries_checked(&refs)?;
    write_file_atomic(out_zip, &zip, false)?;
    let zip_hash = to_hex(&blake3_hash(&zip));
    let names: Vec<&str> = owned.iter().map(|(n, _, _)| n.as_str()).collect();
    Ok(if json {
        let files_json = names.iter().map(|n| format!("\"{}\"", json_esc(n))).collect::<Vec<_>>().join(",");
        format!(
            "{{\"provider_id\":\"{}\",\"brand_name\":\"{}\",\"out_zip\":\"{}\",\"bytes\":{},\"blake3\":\"{zip_hash}\",\"files\":[{files_json}]}}\n",
            json_esc(&boot.provider_id), json_esc(&boot.brand_name), json_esc(&out_zip.display().to_string()), zip.len()
        )
    } else {
        format!(
            "Built co-branded bundle for '{}' ({}): {} ({} bytes, {} files: {})\nblake3:{zip_hash}\n",
            boot.brand_name, boot.provider_id, out_zip.display(), zip.len(), names.len(), names.join(", ")
        )
    })
}

fn write_output(path: &Path, data: &[u8]) -> Result<(), String> {
    write_file_atomic(path, data, false)
}

pub(super) fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes { out.push(HEX[(b >> 4) as usize] as char); out.push(HEX[(b & 0x0F) as usize] as char); }
    out
}

pub(super) fn json_esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"), '\x08' => o.push_str("\\b"),
            '\x0C' => o.push_str("\\f"), '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => { let _ = write!(o, "\\u{:04x}", c as u32); }
            _ => o.push(c),
        }
    }
    o
}
