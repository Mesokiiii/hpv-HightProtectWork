//! Dual-hash atomic binary staging (`.tmp` + `sync_all` -> `.staged`) and pre-apply network heal.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use crate::os::net::resilience::heal::heal_network_state;
use crate::os::net::OsNetError;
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

/// Verifies exact length, constant-time dual hashes (`SHA3-512` + `BLAKE3`), and binary format,
/// then atomically writes `stage_dir/<safe_name>.tmp` + `sync_all()` + rename -> `.staged`.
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
    let tmp_path = stage_dir.join(format!("{safe_name}.tmp"));
    let staged_path = stage_dir.join(format!("{safe_name}.staged"));

    let _ = fs::remove_file(&tmp_path);
    write_synced_file(&tmp_path, raw_bytes)?;

    if let Err(err) = verify_asset_file(&tmp_path, asset) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if staged_path.exists() {
        let _ = fs::remove_file(&staged_path);
    }
    if let Err(err) = fs::rename(&tmp_path, &staged_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(UpdateError::from(err));
    }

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
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(UpdateError::InvalidAsset("unsafe asset filename for staging"));
    }
    Ok(name)
}

fn write_synced_file(path: &Path, bytes: &[u8]) -> Result<(), UpdateError> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    if let Err(err) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(UpdateError::from(err));
    }
    Ok(())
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
