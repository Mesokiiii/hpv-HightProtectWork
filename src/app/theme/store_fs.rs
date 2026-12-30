//! Filesystem containment: symlink rejection on every path component,
//! canonical prefix containment, bounded reads, and installed-theme listing.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use super::quota::{validate_theme_id, ThemeError};
use super::store_io::open_no_follow_read;

#[inline]
pub(super) fn map_io(err: std::io::Error) -> ThemeError {
    if err.kind() == std::io::ErrorKind::NotFound {
        ThemeError::NotFound
    } else {
        ThemeError::Io(err.to_string())
    }
}

/// Verifies `path` exists and is NOT a symlink (`symlink_metadata()`).
pub(super) fn reject_symlink(path: &Path) -> Result<fs::Metadata, ThemeError> {
    let meta = fs::symlink_metadata(path).map_err(map_io)?;
    if meta.file_type().is_symlink() {
        return Err(ThemeError::SymlinkRejected);
    }
    Ok(meta)
}

/// Ensures `path` is a non-symlink directory (creating it safely if absent).
pub(super) fn ensure_dir_no_symlink(path: &Path) -> Result<(), ThemeError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => return Err(ThemeError::SymlinkRejected),
        Ok(m) if !m.is_dir() => return Err(ThemeError::Io("expected directory".into())),
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(ThemeError::Io(e.to_string())),
    }
    fs::create_dir_all(path).map_err(|e| ThemeError::Io(e.to_string()))?;
    if !reject_symlink(path)?.is_dir() {
        return Err(ThemeError::Io("created path is not a directory".into()));
    }
    Ok(())
}

/// Resolves and canonicalizes a single target file, rejecting symlinks or jail escapes.
pub(super) fn resolve_confined_target(
    root: &Path,
    theme_id: &str,
    asset_name: Option<&str>,
) -> Result<(PathBuf, fs::Metadata), ThemeError> {
    if !reject_symlink(root)?.is_dir() {
        return Err(ThemeError::NotFound);
    }
    let theme_dir = root.join(theme_id);
    if !reject_symlink(&theme_dir)?.is_dir() {
        return Err(ThemeError::NotFound);
    }
    let target = match asset_name {
        None => theme_dir.join("theme.css"),
        Some(name) => {
            let assets_dir = theme_dir.join("assets");
            if !reject_symlink(&assets_dir)?.is_dir() {
                return Err(ThemeError::NotFound);
            }
            assets_dir.join(name)
        }
    };
    let meta = reject_symlink(&target)?;
    if !meta.is_file() {
        return Err(ThemeError::NotFound);
    }
    let canon_root = fs::canonicalize(root).map_err(map_io)?;
    let canon_theme = fs::canonicalize(&theme_dir).map_err(map_io)?;
    let canon_target = fs::canonicalize(&target).map_err(map_io)?;
    if !canon_theme.starts_with(&canon_root) || !canon_target.starts_with(&canon_theme) {
        return Err(ThemeError::SymlinkRejected);
    }
    Ok((canon_target, meta))
}

/// Confined bounded read of `<root>/<theme_id>/[assets/]<name>`.
pub(super) fn canonical_confined_read(
    root: &Path,
    theme_id: &str,
    asset_name: Option<&str>,
    max_bytes: usize,
) -> Result<Vec<u8>, ThemeError> {
    let (canon_target, meta) = resolve_confined_target(root, theme_id, asset_name)?;
    if meta.len() > max_bytes as u64 {
        return Err(ThemeError::QuotaExceeded("stored file exceeds size cap"));
    }
    read_bounded(&canon_target, max_bytes)
}

/// Reads at most `max_bytes` from `path` (`O_NOFOLLOW` on Unix), returning `QuotaExceeded` if larger.
pub(super) fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, ThemeError> {
    let file = open_no_follow_read(path).map_err(map_io)?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ThemeError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(ThemeError::QuotaExceeded("file exceeded read cap"));
    }
    Ok(buf)
}

/// Lists valid, non-symlink installed theme directories containing a regular `theme.css`.
pub(super) fn list_installed_dirs(root: &Path) -> Vec<String> {
    let Ok(meta) = reject_symlink(root) else { return Vec::new() };
    if !meta.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(root) else { return Vec::new() };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else { continue };
        if validate_theme_id(&name).is_err() {
            continue;
        }
        if resolve_confined_target(root, &name, None).is_ok() {
            out.push(name);
        }
    }
    out
}

/// Deletes `<root>/<theme_id>` after verifying canonical containment and no symlinks.
pub(super) fn remove_confined_theme(root: &Path, theme_id: &str) -> Result<(), ThemeError> {
    reject_symlink(root)?;
    let theme_dir = root.join(theme_id);
    if !reject_symlink(&theme_dir)?.is_dir() {
        return Err(ThemeError::NotFound);
    }
    let canon_root = fs::canonicalize(root).map_err(map_io)?;
    let canon_theme = fs::canonicalize(&theme_dir).map_err(map_io)?;
    if !canon_theme.starts_with(&canon_root) || canon_theme == canon_root {
        return Err(ThemeError::SymlinkRejected);
    }
    fs::remove_dir_all(&canon_theme).map_err(|e| ThemeError::Io(e.to_string()))
}
