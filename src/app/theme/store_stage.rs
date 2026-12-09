//! Theme bundle quota checks, atomic staged installs, and active-theme persistence.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use super::asset_sandbox::validate_asset_bytes;
use super::quota::{validate_asset_name, ThemeError, MAX_THEME_TOTAL_BYTES};
use super::store_fs::{ensure_dir_no_symlink, read_bounded, reject_symlink};

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

#[inline]
pub(super) fn next_nonce() -> u64 {
    let pid = u64::from(std::process::id());
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    (pid << 32) ^ seq
}

/// Validates every asset filename, uniqueness, binary/SVG safety, and combined 2 MiB quota.
pub(super) fn validate_bundle_assets<'a>(
    css_len: usize,
    assets: &[(&'a str, &'a [u8])],
) -> Result<(Vec<(&'a str, &'a [u8])>, usize), ThemeError> {
    let mut total = css_len;
    if total > MAX_THEME_TOTAL_BYTES {
        return Err(ThemeError::QuotaExceeded("theme exceeds 2 MiB total quota"));
    }
    let mut seen = BTreeSet::new();
    let mut checked = Vec::with_capacity(assets.len());
    for &(raw_name, bytes) in assets {
        let (name, kind) = validate_asset_name(raw_name)?;
        if !seen.insert(name) {
            return Err(ThemeError::InvalidAssetName("duplicate asset filename"));
        }
        validate_asset_bytes(kind, bytes)?;
        total = total
            .checked_add(bytes.len())
            .ok_or(ThemeError::QuotaExceeded("total size overflow"))?;
        if total > MAX_THEME_TOTAL_BYTES {
            return Err(ThemeError::QuotaExceeded("theme exceeds 2 MiB total quota"));
        }
        checked.push((name, bytes));
    }
    Ok((checked, total))
}

/// Stages sanitized `theme.css` + validated assets in `.tmp-*` and atomically swaps into place.
pub(super) fn atomic_stage_install(
    root: &Path,
    theme_id: &str,
    clean_css: &[u8],
    assets: &[(&str, &[u8])],
) -> Result<(), ThemeError> {
    ensure_dir_no_symlink(root)?;
    let nonce = next_nonce();
    let stage = root.join(format!(".tmp-{theme_id}-{nonce}"));
    let write_res = (|| -> Result<(), ThemeError> {
        fs::create_dir(&stage).map_err(|e| ThemeError::Io(e.to_string()))?;
        fs::write(stage.join("theme.css"), clean_css).map_err(|e| ThemeError::Io(e.to_string()))?;
        if !assets.is_empty() {
            let assets_dir = stage.join("assets");
            fs::create_dir(&assets_dir).map_err(|e| ThemeError::Io(e.to_string()))?;
            for &(name, data) in assets {
                fs::write(assets_dir.join(name), data).map_err(|e| ThemeError::Io(e.to_string()))?;
            }
        }
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_dir_all(&stage);
        return Err(e);
    }
    swap_directory(root, theme_id, &stage, nonce)
}

fn swap_directory(root: &Path, theme_id: &str, stage: &Path, nonce: u64) -> Result<(), ThemeError> {
    let dest = root.join(theme_id);
    let existed = match fs::symlink_metadata(&dest) {
        Ok(m) if m.file_type().is_symlink() => {
            let _ = fs::remove_dir_all(stage);
            return Err(ThemeError::SymlinkRejected);
        }
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            let _ = fs::remove_dir_all(stage);
            return Err(ThemeError::Io(e.to_string()));
        }
    };
    if !existed {
        return fs::rename(stage, &dest).map_err(|e| {
            let _ = fs::remove_dir_all(stage);
            ThemeError::Io(e.to_string())
        });
    }
    let backup = root.join(format!(".bak-{theme_id}-{nonce}"));
    if let Err(e) = fs::rename(&dest, &backup) {
        let _ = fs::remove_dir_all(stage);
        return Err(ThemeError::Io(e.to_string()));
    }
    if let Err(e) = fs::rename(stage, &dest) {
        let _ = fs::rename(&backup, &dest);
        let _ = fs::remove_dir_all(stage);
        return Err(ThemeError::Io(e.to_string()));
    }
    let _ = fs::remove_dir_all(&backup);
    Ok(())
}

/// Reads persisted non-symlink `active.txt` (bounded to 64 bytes).
pub(super) fn read_active_file(root: &Path, file_name: &str) -> Option<String> {
    let path = root.join(file_name);
    if !reject_symlink(&path).ok()?.is_file() {
        return None;
    }
    let raw = read_bounded(&path, 64).ok()?;
    let text = core::str::from_utf8(&raw).ok()?.trim();
    if text.is_empty() { None } else { Some(text.to_owned()) }
}

/// Atomically writes `active.txt` under `root` after rejecting symlinks.
pub(super) fn write_active_file(root: &Path, file_name: &str, theme_id: &str) -> Result<(), ThemeError> {
    ensure_dir_no_symlink(root)?;
    let dest = root.join(file_name);
    if fs::symlink_metadata(&dest).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(ThemeError::SymlinkRejected);
    }
    let tmp = root.join(format!(".active-{}.tmp", next_nonce()));
    fs::write(&tmp, theme_id.as_bytes()).map_err(|e| ThemeError::Io(e.to_string()))?;
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ThemeError::Io(e.to_string())
    })
}
