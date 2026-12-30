//! Dual-hash atomic binary staging (random `.tmp` + `sync_all` + `+x` -> `.staged`) and heal.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::os::net::resilience::heal::heal_network_state;
use crate::os::net::OsNetError;
use crate::updater::core_mgr::staging_fs::{
    apply_exec_mode, symlink_meta_opt, sync_parent_dir, unique_temp_path, write_synced_new,
};
use crate::updater::error::UpdateError;
use crate::updater::manifest::format::{ReleaseManifest, SemVer};
use crate::updater::manifest::verify::{verify_asset_bytes, verify_asset_file};

pub use super::bin_format::verify_binary_format;

/// Cryptographically verified binary artifact staged atomically on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedArtifact {
    pub path: PathBuf,
    pub version: SemVer,
    pub sha3_512: [u8; 64],
    pub blake3: [u8; 32],
}

/// Verifies exact length, constant-time dual hashes (`SHA3-512` + `BLAKE3`), and target binary
/// format, then atomically writes random `.tmp` + `sync_all()` + `+x` -> `<safe_name>.staged`.
pub fn verify_and_stage_artifact(
    manifest: &ReleaseManifest,
    asset_index: usize,
    raw_bytes: &[u8],
    stage_dir: &Path,
) -> Result<StagedArtifact, UpdateError> {
    manifest.validate()?;
    let asset = manifest.assets.get(asset_index).ok_or(UpdateError::AssetNotFound)?;
    verify_asset_bytes(raw_bytes, asset)?;
    verify_binary_format(raw_bytes)?;

    let safe_name = sanitize_stage_name(&asset.name)?;
    fs::create_dir_all(stage_dir)?;
    let tmp_path = unique_temp_path(stage_dir, safe_name, "tmp")?;
    let staged_path = stage_dir.join(format!("{safe_name}.staged"));

    write_synced_new(&tmp_path, raw_bytes)?;

    if let Err(err) = apply_exec_mode(&tmp_path, None) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = verify_asset_file(&tmp_path, asset) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Some(meta) = symlink_meta_opt(&staged_path)? {
        if !meta.file_type().is_file() {
            let _ = fs::remove_file(&tmp_path);
            return Err(UpdateError::InvalidAsset("staged path is not a regular file"));
        }
    }
    if let Err(err) = fs::rename(&tmp_path, &staged_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(UpdateError::from(err));
    }
    sync_parent_dir(&staged_path);

    if let Err(err) = verify_asset_file(&staged_path, asset) {
        let _ = fs::remove_file(&staged_path);
        return Err(err);
    }

    Ok(StagedArtifact {
        path: staged_path,
        version: manifest.version,
        sha3_512: asset.sha3_512,
        blake3: asset.blake3,
    })
}

/// Heals OS network state (proxy/WFP/nftables/routes/DNS) BEFORE binary swap or service restart.
pub fn prepare_safe_apply(data_dir: &Path, dry_run: bool) -> Result<String, UpdateError> {
    let report = heal_network_state(data_dir, false, dry_run).map_err(map_os_net_error)?;
    Ok(report.format_summary())
}

fn sanitize_stage_name(name: &str) -> Result<&str, UpdateError> {
    let valid = !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains("..")
        && !name.ends_with('.')
        && !name.ends_with(' ')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(UpdateError::InvalidAsset("unsafe asset filename for staging"));
    }
    Ok(name)
}

#[inline]
fn map_os_net_error(err: OsNetError) -> UpdateError {
    match err {
        OsNetError::AccessDenied(_) => UpdateError::Io(ErrorKind::PermissionDenied),
        OsNetError::InvalidInput(_) | OsNetError::InvalidState(_) => {
            UpdateError::Io(ErrorKind::InvalidInput)
        }
        OsNetError::UnsupportedPlatform => UpdateError::Io(ErrorKind::Unsupported),
        _ => UpdateError::Io(ErrorKind::Other),
    }
}
