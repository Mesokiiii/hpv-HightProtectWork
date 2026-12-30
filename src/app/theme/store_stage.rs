//! Theme bundle quota checks, atomic staged installs, and active-theme persistence.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use super::asset_sandbox::validate_asset_bytes;
use super::quota::{validate_asset_name, ThemeError, MAX_THEME_TOTAL_BYTES};
use super::store_fs::{ensure_dir_no_symlink, read_bounded, reject_symlink};
use super::store_io::{random_nonce, sync_dir, write_new_synced};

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

/// Stages sanitized `theme.css` + validated assets in `.tmp-*` (`sync_all`) and atomically swaps.
pub(super) fn atomic_stage_install(
    root: &Path,
    theme_id: &str,
    clean_css: &[u8],
    assets: &[(&str, &[u8])],
) -> Result<(), ThemeError> {
    ensure_dir_no_symlink(root)?;
    let nonce = random_nonce()?;
    let stage = root.join(format!(".tmp-{theme_id}-{nonce:016x}"));
    let write_res = (|| -> Result<(), ThemeError> {
        fs::create_dir(&stage).map_err(|e| ThemeError::Io(e.to_string()))?;
        write_new_synced(&stage.join("theme.css"), clean_css)?;
        if !assets.is_empty() {
            let assets_dir = stage.join("assets");
            fs::create_dir(&assets_dir).map_err(|e| ThemeError::Io(e.to_string()))?;
            for &(name, data) in assets {
                write_new_synced(&assets_dir.join(name), data)?;
            }
            sync_dir(&assets_dir)?;
        }
        sync_dir(&stage)
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_dir_all(&stage);
        return Err(e);
    }
    swap_directory(root, theme_id, &stage, nonce)?;
    sync_dir(root)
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
    let backup = root.join(format!(".bak-{theme_id}-{nonce:016x}"));
    match fs::symlink_metadata(&backup) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => {
            let _ = fs::remove_dir_all(stage);
            return Err(ThemeError::SymlinkRejected);
        }
        Err(e) => {
            let _ = fs::remove_dir_all(stage);
            return Err(ThemeError::Io(e.to_string()));
        }
    }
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

/// Atomically writes `active.txt` via CSPRNG temp (`create_new` + `O_NOFOLLOW` + `sync_all`).
pub(super) fn write_active_file(root: &Path, file_name: &str, theme_id: &str) -> Result<(), ThemeError> {
    ensure_dir_no_symlink(root)?;
    let dest = root.join(file_name);
    if fs::symlink_metadata(&dest).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Err(ThemeError::SymlinkRejected);
    }
    let tmp = root.join(format!(".active-{:016x}.tmp", random_nonce()?));
    write_new_synced(&tmp, theme_id.as_bytes()).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ThemeError::Io(e.to_string())
    })?;
    sync_dir(root)
}
