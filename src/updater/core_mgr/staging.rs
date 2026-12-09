//! Atomic disk staging pipeline: verify in RAM -> write `.tmp` -> re-verify on disk ->
//! back up `.prev` -> atomically replace target with automatic failure rollback.

use core::sync::atomic::{AtomicU64, Ordering};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::updater::error::UpdateError;
use crate::updater::manifest::format::ReleaseAsset;
use crate::updater::manifest::verify::{verify_asset_bytes, verify_asset_file};
use crate::updater::self_upd::rollback::{append_suffix, backup_path_for, rollback_previous};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically stages and installs a verified artifact to `dest_path`.
///
/// Pipeline guarantees:
/// 1. Validates asset metadata and verifies `bytes` (length + SHA3-512 + BLAKE3) BEFORE disk I/O.
/// 2. Writes a fresh exclusive `.tmp` file in `staging_dir` and flushes with `sync_all()`.
/// 3. Re-verifies exact size + SHA3-512 + BLAKE3 directly from the `.tmp` file on disk.
/// 4. Backs up any existing `dest_path` to `<dest_path>.prev`.
/// 5. Atomically swaps `.tmp` into `dest_path` (with cross-volume fallback + immediate rollback).
/// 6. Re-verifies final `dest_path` on disk; restores `.prev` automatically on any mismatch.
///
/// Returns `Ok(Some(prev_path))` when an existing target was backed up, or `Ok(None)` on
/// fresh installation.
pub fn stage_verified_artifact(
    staging_dir: &Path,
    dest_path: &Path,
    bytes: &[u8],
    expected_asset: &ReleaseAsset,
) -> Result<Option<PathBuf>, UpdateError> {
    verify_asset_bytes(bytes, expected_asset)?;

    let file_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or(UpdateError::InvalidAsset("destination path missing valid filename"))?;
    let dest_parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    fs::create_dir_all(staging_dir)?;
    fs::create_dir_all(dest_parent)?;

    let tmp_path = unique_tmp_path(staging_dir, file_name);
    write_synced_new(&tmp_path, bytes)?;

    if let Err(err) = verify_asset_file(&tmp_path, expected_asset) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let prev_path = backup_path_for(dest_path);
    let had_existing = backup_existing_target(dest_path, &prev_path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        err
    })?;

    if let Err(err) = move_staged_into_place(&tmp_path, dest_path, expected_asset) {
        let _ = fs::remove_file(&tmp_path);
        if had_existing {
            let _ = fs::rename(&prev_path, dest_path);
        }
        return Err(err);
    }

    if let Err(err) = verify_asset_file(dest_path, expected_asset) {
        if had_existing {
            let _ = rollback_previous(dest_path);
        } else {
            let _ = fs::remove_file(dest_path);
        }
        return Err(err);
    }

    Ok(if had_existing { Some(prev_path) } else { None })
}

fn unique_tmp_path(staging_dir: &Path, file_name: &str) -> PathBuf {
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    staging_dir.join(format!("{file_name}.{pid}.{seq}.tmp"))
}

fn write_synced_new(path: &Path, bytes: &[u8]) -> Result<(), UpdateError> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    if let Err(err) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(UpdateError::from(err));
    }
    Ok(())
}

fn backup_existing_target(dest_path: &Path, prev_path: &Path) -> Result<bool, UpdateError> {
    if !dest_path.exists() {
        return Ok(false);
    }
    if prev_path.exists() {
        fs::remove_file(prev_path)?;
    }
    fs::rename(dest_path, prev_path)?;
    Ok(true)
}

fn move_staged_into_place(
    tmp_path: &Path,
    dest_path: &Path,
    expected_asset: &ReleaseAsset,
) -> Result<(), UpdateError> {
    match fs::rename(tmp_path, dest_path) {
        Ok(()) => Ok(()),
        Err(err) if is_cross_device(&err) => {
            let local_tmp = append_suffix(dest_path, ".stage.tmp");
            let _ = fs::remove_file(&local_tmp);
            fs::copy(tmp_path, &local_tmp)?;
            if let Ok(f) = OpenOptions::new().write(true).open(&local_tmp) {
                let _ = f.sync_all();
            }
            if let Err(verr) = verify_asset_file(&local_tmp, expected_asset) {
                let _ = fs::remove_file(&local_tmp);
                return Err(verr);
            }
            fs::rename(&local_tmp, dest_path)?;
            let _ = fs::remove_file(tmp_path);
            Ok(())
        }
        Err(err) => Err(UpdateError::from(err)),
    }
}

#[inline]
fn is_cross_device(err: &std::io::Error) -> bool {
    // Win32 ERROR_NOT_SAME_DEVICE = 17; POSIX EXDEV = 18.
    matches!(err.raw_os_error(), Some(17) | Some(18))
}
