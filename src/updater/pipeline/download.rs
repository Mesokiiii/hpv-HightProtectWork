//! End-to-end verified release download and atomic staging pipeline.

use std::fs;
use std::path::{Path, PathBuf};

use crate::updater::core_mgr::staging_fs::{
    apply_exec_mode, file_mode_of, symlink_meta_opt, sync_parent_dir,
};
use crate::updater::error::UpdateError;
use crate::updater::manifest::format::SemVer;
use crate::updater::manifest::verify::verify_asset_file;
use crate::updater::pipeline::checker::{
    select_platform_asset_index, verify_and_decode_manifest_offline,
};
use crate::updater::pipeline::fetch::{fetch_signed_manifest_bytes, fetch_verified_asset_bytes};
use crate::updater::pipeline::staging_exec::verify_and_stage_artifact;
use crate::updater::pipeline::state::{UpdateStage, UpdateTrustAnchor, VerifiedUpdateInfo};
use crate::updater::pipeline::url_guard::validate_https_url;

/// Fully verified and atomically staged update artifact ready to launch/apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedUpdate {
    pub manifest_info: VerifiedUpdateInfo,
    pub asset_name: String,
    pub staged_path: PathBuf,
    pub version: SemVer,
}

/// Downloads, PQ+Ed25519 verifies, dual-hash validates, and stages the platform update asset.
pub fn download_and_stage_update(
    manifest_url: &str,
    stage_dir: &Path,
    trust: &UpdateTrustAnchor,
) -> Result<DownloadedUpdate, UpdateError> {
    validate_https_url(manifest_url, trust)?;
    let raw = fetch_signed_manifest_bytes(manifest_url, trust)?;
    let (manifest, mut info) = verify_and_decode_manifest_offline(&raw, trust)?;
    if info.stage != UpdateStage::Available {
        return Err(UpdateError::DowngradeRejected {
            current: trust.current_version,
            candidate: manifest.version,
        });
    }

    let asset_idx = select_platform_asset_index(&manifest).ok_or(UpdateError::AssetNotFound)?;
    let asset = &manifest.assets[asset_idx];
    let bytes = fetch_verified_asset_bytes(&asset.url, asset.size, trust)?;
    let staged = verify_and_stage_artifact(&manifest, asset_idx, &bytes, stage_dir)?;

    let final_path = stage_dir.join(&asset.name);
    let prev_mode = if let Some(meta) = symlink_meta_opt(&final_path)? {
        if !meta.file_type().is_file() {
            let _ = fs::remove_file(&staged.path);
            return Err(UpdateError::InvalidAsset("final path is not a regular file"));
        }
        file_mode_of(&meta)
    } else {
        None
    };
    if let Err(err) = apply_exec_mode(&staged.path, prev_mode) {
        let _ = fs::remove_file(&staged.path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&staged.path, &final_path) {
        let _ = fs::remove_file(&staged.path);
        return Err(UpdateError::from(err));
    }
    sync_parent_dir(&final_path);
    if let Err(err) = verify_asset_file(&final_path, asset) {
        let _ = fs::remove_file(&final_path);
        return Err(err);
    }

    info.dual_hash_verified = true;
    info.stage = UpdateStage::StagedVerified;
    info.detail = format!(
        "staged & dual-hash verified v{} ({}, {} bytes)",
        manifest.version, asset.name, asset.size
    );
    Ok(DownloadedUpdate {
        manifest_info: info,
        asset_name: asset.name.clone(),
        staged_path: final_path,
        version: manifest.version,
    })
}
