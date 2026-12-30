//! Automatic `.prev` rollback helper when a newly applied binary fails health checks.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::updater::core_mgr::staging_fs::{symlink_meta_opt, sync_parent_dir, unique_temp_path};
use crate::updater::error::UpdateError;

/// Outcome of a post-update health check + automatic rollback guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackOutcome {
    /// Health check passed; newly applied binary remains active.
    Healthy,
    /// Health check failed; `.prev` backup was atomically restored to the target path.
    RolledBack(PathBuf),
}

/// Computes the deterministic backup path `<dest_path>.prev`.
pub fn backup_path_for(dest_path: &Path) -> PathBuf {
    append_suffix(dest_path, ".prev")
}

/// Computes the legacy quarantine path `<dest_path>.failed`.
pub(crate) fn failed_path_for(dest_path: &Path) -> PathBuf {
    append_suffix(dest_path, ".failed")
}

/// Atomically restores `<dest_path>.prev` back over `dest_path`.
///
/// Uses `symlink_metadata`, a unique `.failed.<pid>.<rand>` quarantine path, and propagates
/// restore failures if moving the quarantined file back fails.
pub fn rollback_previous(dest_path: &Path) -> Result<PathBuf, UpdateError> {
    let prev_path = backup_path_for(dest_path);
    let prev_meta = symlink_meta_opt(&prev_path)?.ok_or(UpdateError::NoBackupAvailable)?;
    if !prev_meta.file_type().is_file() {
        return Err(UpdateError::NoBackupAvailable);
    }

    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or(UpdateError::InvalidAsset("destination path missing valid filename"))?;
    let failed_path = unique_temp_path(parent, fname, "failed")?;
    let moved_broken = if symlink_meta_opt(dest_path)?.is_some() {
        fs::rename(dest_path, &failed_path)?;
        true
    } else {
        false
    };

    if let Err(err) = fs::rename(&prev_path, dest_path) {
        if moved_broken {
            fs::rename(&failed_path, dest_path).map_err(UpdateError::from)?;
            sync_parent_dir(dest_path);
        }
        return Err(UpdateError::from(err));
    }

    if moved_broken {
        let _ = fs::remove_file(&failed_path);
    }
    sync_parent_dir(dest_path);
    Ok(dest_path.to_path_buf())
}

/// Runs `health_check(dest_path)` and automatically restores `.prev` if it returns `false`.
pub fn rollback_if_unhealthy<F>(
    dest_path: &Path,
    health_check: F,
) -> Result<RollbackOutcome, UpdateError>
where
    F: FnOnce(&Path) -> bool,
{
    if health_check(dest_path) {
        Ok(RollbackOutcome::Healthy)
    } else {
        let restored = rollback_previous(dest_path)?;
        Ok(RollbackOutcome::RolledBack(restored))
    }
}

/// Best-effort removal of `<dest_path>.prev` and `.failed` quarantine files after verified health.
pub fn cleanup_backup(dest_path: &Path) {
    let _ = fs::remove_file(backup_path_for(dest_path));
    let _ = fs::remove_file(failed_path_for(dest_path));
    if let (Some(parent), Some(fname)) = (dest_path.parent(), dest_path.file_name().and_then(|n| n.to_str())) {
        let prefix = format!("{fname}.");
        if let Ok(rd) = fs::read_dir(parent) {
            for ent in rd.flatten() {
                let name = ent.file_name();
                let s = name.to_string_lossy();
                if s.starts_with(&prefix) && s.ends_with(".failed") {
                    let _ = fs::remove_file(ent.path());
                }
            }
        }
    }
}

pub(crate) fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}
