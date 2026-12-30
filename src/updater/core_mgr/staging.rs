//! Atomic disk staging pipeline: verify in RAM -> write random `.tmp` -> re-verify on disk ->
//! back up `.prev` -> atomically replace target with automatic failure rollback.

use std::fs;
use std::path::{Path, PathBuf};

use crate::updater::core_mgr::staging_fs::{
    apply_exec_mode, copy_synced_new, file_mode_of, symlink_meta_opt, sync_parent_dir,
    unique_temp_path, write_synced_new,
};
use crate::updater::error::UpdateError;
use crate::updater::manifest::format::ReleaseAsset;
use crate::updater::manifest::verify::{verify_asset_bytes, verify_asset_file};
use crate::updater::self_upd::rollback::{backup_path_for, rollback_previous};

/// Atomically stages and installs a verified artifact to `dest_path`.
pub fn stage_verified_artifact(
    staging_dir: &Path,
    dest_path: &Path,
    bytes: &[u8],
    expected_asset: &ReleaseAsset,
) -> Result<Option<PathBuf>, UpdateError> {
    verify_asset_bytes(bytes, expected_asset)?;
    let file_name = dest_file_name(dest_path)?;
    fs::create_dir_all(staging_dir)?;
    let tmp_path = write_verified_temp(staging_dir, file_name, bytes, expected_asset)?;
    install_verified_temp_file(&tmp_path, dest_path, expected_asset)
}

/// Writes `bytes` to a random exclusive temp file in `staging_dir` and re-verifies on disk.
pub(crate) fn write_verified_temp(
    staging_dir: &Path,
    file_name: &str,
    bytes: &[u8],
    expected_asset: &ReleaseAsset,
) -> Result<PathBuf, UpdateError> {
    fs::create_dir_all(staging_dir)?;
    let tmp_path = unique_temp_path(staging_dir, file_name, "tmp")?;
    write_synced_new(&tmp_path, bytes)?;
    if let Err(err) = verify_asset_file(&tmp_path, expected_asset) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(tmp_path)
}

/// Installs an already-verified temp file atomically into `dest_path` without re-writing from RAM.
pub(crate) fn install_verified_temp_file(
    tmp_path: &Path,
    dest_path: &Path,
    expected_asset: &ReleaseAsset,
) -> Result<Option<PathBuf>, UpdateError> {
    let file_name = dest_file_name(dest_path)?;
    let dest_parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dest_parent)?;

    let prev_path = backup_path_for(dest_path);
    let prev_mode = match backup_existing_target(dest_path, &prev_path) {
        Ok(m) => m,
        Err(err) => {
            let _ = fs::remove_file(tmp_path);
            return Err(err);
        }
    };
    let had_existing = prev_mode.is_some();

    let mode_to_apply = prev_mode.flatten();
    if let Err(err) = apply_exec_mode(tmp_path, mode_to_apply).and_then(|()| {
        move_staged_into_place(tmp_path, dest_parent, file_name, dest_path, expected_asset, mode_to_apply)
    }) {
        let _ = fs::remove_file(tmp_path);
        if had_existing { let _ = fs::rename(&prev_path, dest_path); }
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
    sync_parent_dir(dest_path);
    Ok(if had_existing { Some(prev_path) } else { None })
}

fn dest_file_name(dest_path: &Path) -> Result<&str, UpdateError> {
    dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or(UpdateError::InvalidAsset("destination path missing valid filename"))
}

/// Returns `Ok(None)` if `dest_path` absent, `Ok(Some(mode_opt))` if backed up to `prev_path`.
fn backup_existing_target(dest_path: &Path, prev_path: &Path) -> Result<Option<Option<u32>>, UpdateError> {
    let Some(meta) = symlink_meta_opt(dest_path)? else {
        return Ok(None);
    };
    let mode = file_mode_of(&meta);
    if symlink_meta_opt(prev_path)?.is_some() {
        fs::remove_file(prev_path)?;
    }
    fs::rename(dest_path, prev_path)?;
    Ok(Some(mode))
}

fn move_staged_into_place(
    tmp_path: &Path,
    dest_parent: &Path,
    file_name: &str,
    dest_path: &Path,
    expected_asset: &ReleaseAsset,
    mode_to_apply: Option<u32>,
) -> Result<(), UpdateError> {
    match fs::rename(tmp_path, dest_path) {
        Ok(()) => Ok(()),
        Err(err) if is_cross_device(&err) => {
            let local_tmp = unique_temp_path(dest_parent, file_name, "stage.tmp")?;
            copy_synced_new(tmp_path, &local_tmp)?;
            if let Err(merr) = apply_exec_mode(&local_tmp, mode_to_apply) {
                let _ = fs::remove_file(&local_tmp);
                return Err(merr);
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
    matches!(err.raw_os_error(), Some(17) | Some(18))
}
