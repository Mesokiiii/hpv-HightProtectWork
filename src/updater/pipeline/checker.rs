//! Offline & online post-quantum hybrid-signed release manifest verification pipeline.

use crate::updater::error::UpdateError;
use crate::updater::manifest::format::{ReleaseAsset, ReleaseManifest};
use crate::updater::manifest::verify::verify_manifest;
use crate::updater::pipeline::envelope::split_signed_manifest;
use crate::updater::pipeline::fetch::fetch_signed_manifest_bytes;
use crate::updater::pipeline::state::{
    hex_prefix_8, UpdateStage, UpdateTrustAnchor, VerifiedUpdateInfo,
};
use crate::updater::pipeline::url_guard::validate_https_url;

pub use crate::updater::pipeline::envelope::{
    encode_signed_manifest, pack_signed_manifest, SIGNED_MANIFEST_MAGIC,
};
pub use crate::updater::pipeline::fetch::MAX_SIGNED_MANIFEST_BYTES;

/// Verifies a raw signed manifest bundle offline, returning both decoded manifest and status info.
///
/// Enforces:
/// 1. Mandatory Hybrid Ed25519 + PQ WOTS+/Merkle signature check BEFORE parsing untrusted bytes.
/// 2. Strict SemVer anti-downgrade (`candidate < current` rejected; `candidate == current` -> `UpToDate`).
/// 3. Minimum upgrade floor (`current >= min_version`, `candidate >= min_version`).
/// 4. Strict `https://` + `trust.allowed_hosts` validation on EVERY asset URL in the manifest.
pub fn verify_and_decode_manifest_offline(
    raw_manifest: &[u8],
    trust: &UpdateTrustAnchor,
) -> Result<(ReleaseManifest, VerifiedUpdateInfo), UpdateError> {
    let (canonical, sig) = split_signed_manifest(raw_manifest)?;
    let (manifest, stage) = match verify_manifest(
        canonical,
        &sig,
        &trust.verifying_key,
        trust.current_version,
    ) {
        Ok(manifest) => (manifest, UpdateStage::Available),
        Err(UpdateError::DowngradeRejected { current, candidate }) if current == candidate => {
            // `verify_manifest` verified BOTH Ed25519 and PQ signatures prior to SemVer check.
            let manifest = ReleaseManifest::from_canonical_bytes(canonical)?;
            (manifest, UpdateStage::UpToDate)
        }
        Err(err) => return Err(err),
    };

    for asset in &manifest.assets {
        validate_https_url(&asset.url, trust)?;
    }

    let info = build_verified_info(&manifest, stage, trust);
    Ok((manifest, info))
}

/// Verifies a raw signed manifest bundle offline against `trust`.
pub fn verify_signed_manifest_offline(
    raw_manifest: &[u8],
    trust: &UpdateTrustAnchor,
) -> Result<VerifiedUpdateInfo, UpdateError> {
    verify_and_decode_manifest_offline(raw_manifest, trust).map(|(_, info)| info)
}

/// Validates `url` against `https://` + `trust.allowed_hosts`, downloads up to 256 KiB, and verifies.
pub fn check_manifest_url(
    url: &str,
    trust: &UpdateTrustAnchor,
) -> Result<VerifiedUpdateInfo, UpdateError> {
    validate_https_url(url, trust)?;
    let raw = fetch_signed_manifest_bytes(url, trust)?;
    verify_signed_manifest_offline(&raw, trust)
}

fn build_verified_info(
    manifest: &ReleaseManifest,
    stage: UpdateStage,
    trust: &UpdateTrustAnchor,
) -> VerifiedUpdateInfo {
    let selected = if stage == UpdateStage::Available {
        select_platform_asset_index(manifest).and_then(|i| manifest.assets.get(i))
    } else {
        None
    };
    let (available_version, artifact_url, artifact_size, sha3_512_prefix, blake3_prefix, detail) =
        match (stage, selected) {
            (UpdateStage::Available, Some(asset)) => (
                Some(manifest.version.to_string()),
                Some(asset.url.clone()),
                asset.size,
                hex_prefix_8(&asset.sha3_512),
                hex_prefix_8(&asset.blake3),
                format!(
                    "verified PQ+Ed25519 manifest v{} ({}, {} bytes)",
                    manifest.version, asset.name, asset.size
                ),
            ),
            (UpdateStage::Available, None) => (
                Some(manifest.version.to_string()),
                None,
                0,
                String::new(),
                String::new(),
                format!("verified PQ+Ed25519 manifest v{} (no assets)", manifest.version),
            ),
            _ => (
                None,
                None,
                0,
                String::new(),
                String::new(),
                format!("up to date at v{}", manifest.version),
            ),
        };
    VerifiedUpdateInfo {
        current_version: trust.current_version.to_string(),
        available_version,
        stage,
        pq_signature_verified: true,
        dual_hash_verified: false,
        artifact_url,
        artifact_size,
        sha3_512_prefix,
        blake3_prefix,
        detail,
    }
}

/// Picks the preferred platform asset index (Windows prefers `*setup*.exe`, then `.exe`/`win64`).
pub(crate) fn select_platform_asset_index(manifest: &ReleaseManifest) -> Option<usize> {
    #[cfg(windows)]
    {
        let is_setup = |a: &ReleaseAsset| {
            let l = a.name.to_ascii_lowercase();
            l.contains("setup") && l.ends_with(".exe")
        };
        let is_win = |a: &ReleaseAsset| {
            let l = a.name.to_ascii_lowercase();
            l.ends_with(".exe") || l.contains("windows") || l.contains("win64")
        };
        manifest.assets.iter().position(is_setup)
            .or_else(|| manifest.assets.iter().position(is_win))
            .or_else(|| (!manifest.assets.is_empty()).then_some(0))
    }
    #[cfg(not(windows))]
    {
        let is_nix = |a: &ReleaseAsset| {
            let l = a.name.to_ascii_lowercase();
            l.contains("linux") || l.contains("musl")
        };
        manifest.assets.iter().position(is_nix)
            .or_else(|| (!manifest.assets.is_empty()).then_some(0))
    }
}
