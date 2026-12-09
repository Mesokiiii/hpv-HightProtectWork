//! Automatic `.prev` rollback helper when a newly applied binary fails health checks.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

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

/// Computes the temporary quarantine path `<dest_path>.failed` used during rollback.
pub(crate) fn failed_path_for(dest_path: &Path) -> PathBuf {
    append_suffix(dest_path, ".failed")
}

/// Atomically restores `<dest_path>.prev` back over `dest_path`.
///
/// On Windows, moving a live executable aside to `.failed` before renaming `.prev` into
/// place permits safe recovery even when the newly launched binary is still mapped.
pub fn rollback_previous(dest_path: &Path) -> Result<PathBuf, UpdateError> {
    let prev_path = backup_path_for(dest_path);
    let prev_meta = fs::symlink_metadata(&prev_path).map_err(|_| UpdateError::NoBackupAvailable)?;
    if !prev_meta.file_type().is_file() {
        return Err(UpdateError::NoBackupAvailable);
    }

    let failed_path = failed_path_for(dest_path);
    let moved_broken = if dest_path.exists() {
        if failed_path.exists() {
            let _ = fs::remove_file(&failed_path);
        }
        fs::rename(dest_path, &failed_path)?;
        true
    } else {
        false
    };

    if let Err(err) = fs::rename(&prev_path, dest_path) {
        if moved_broken {
            let _ = fs::rename(&failed_path, dest_path);
        }
        return Err(UpdateError::from(err));
    }

    if moved_broken {
        let _ = fs::remove_file(&failed_path);
    }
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

/// Best-effort removal of `<dest_path>.prev` and `<dest_path>.failed` after verified health.
pub fn cleanup_backup(dest_path: &Path) {
    let _ = fs::remove_file(backup_path_for(dest_path));
    let _ = fs::remove_file(failed_path_for(dest_path));
}

pub(crate) fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}
