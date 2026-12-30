//! Safe staged self-update planner: validates PQ manifest, dual hashes, and Authenticode
//! policy BEFORE any disk rename, and never executes unverified binaries.

use std::fs;
use std::path::{Path, PathBuf};

use crate::crypto::signatures::{HybridSignature, HybridVerifyingKey};
use crate::updater::core_mgr::staging::{install_verified_temp_file, write_verified_temp};
use crate::updater::error::UpdateError;
use crate::updater::manifest::format::{ReleaseAsset, SemVer};
use crate::updater::manifest::verify::{verify_asset_bytes, verify_manifest};
use crate::updater::self_upd::authenticode::{
    inspect_pe_authenticode, verify_file_authenticode, AuthenticodePolicy,
};
use crate::updater::self_upd::rollback::backup_path_for;

/// Inspectable atomic step in a validated self-update execution plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateStep {
    StageAndVerifyDisk { staging_dir: PathBuf },
    VerifyOsAuthenticode,
    BackupCurrent { from: PathBuf, to: PathBuf },
    AtomicReplace { target: PathBuf },
    RestartRequired { binary: PathBuf },
}

/// Validated, immutable self-update plan constructed ONLY after cryptographic verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePlan {
    pub current_version: SemVer,
    pub target_version: SemVer,
    pub target_binary: PathBuf,
    pub backup_path: PathBuf,
    pub asset: ReleaseAsset,
    pub auth_policy: AuthenticodePolicy,
    pub pe_has_certificate: bool,
    pub steps: Vec<UpdateStep>,
}

impl UpdatePlan {
    /// Verifies manifest PQ hybrid signature, anti-downgrade policy, asset dual hashes
    /// (SHA3-512 + BLAKE3), and Authenticode pre-checks BEFORE creating an `UpdatePlan`.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        canonical_manifest: &[u8],
        sig: &HybridSignature,
        trusted_vk: &HybridVerifyingKey,
        current_ver: SemVer,
        asset_name: &str,
        payload: &[u8],
        target_binary: PathBuf,
        staging_dir: &Path,
        auth_policy: AuthenticodePolicy,
    ) -> Result<Self, UpdateError> {
        let manifest = verify_manifest(canonical_manifest, sig, trusted_vk, current_ver)?;
        let asset = manifest
            .find_asset(asset_name)
            .ok_or(UpdateError::AssetNotFound)?
            .clone();

        verify_asset_bytes(payload, &asset)?;

        let pe_info = inspect_pe_authenticode(payload);
        let pe_has_certificate = pe_info.has_certificate();
        match auth_policy {
            AuthenticodePolicy::Optional => {}
            AuthenticodePolicy::RequirePeCertificate | AuthenticodePolicy::RequireOsTrusted => {
                if !pe_has_certificate {
                    return Err(UpdateError::AuthenticodeFailed(
                        "binary lacks valid PE Authenticode certificate table",
                    ));
                }
            }
        }

        let backup_path = backup_path_for(&target_binary);
        let mut steps = Vec::with_capacity(5);
        steps.push(UpdateStep::StageAndVerifyDisk {
            staging_dir: staging_dir.to_path_buf(),
        });
        if auth_policy == AuthenticodePolicy::RequireOsTrusted {
            steps.push(UpdateStep::VerifyOsAuthenticode);
        }
        steps.push(UpdateStep::BackupCurrent {
            from: target_binary.clone(),
            to: backup_path.clone(),
        });
        steps.push(UpdateStep::AtomicReplace {
            target: target_binary.clone(),
        });
        steps.push(UpdateStep::RestartRequired {
            binary: target_binary.clone(),
        });

        Ok(Self {
            current_version: current_ver,
            target_version: manifest.version,
            target_binary,
            backup_path,
            asset,
            auth_policy,
            pe_has_certificate,
            steps,
        })
    }

    /// Executes the validated atomic staging & replacement plan WITHOUT launching the binary.
    ///
    /// Writes a single random temp file, verifies dual hashes and OS `WinVerifyTrust` (when
    /// required) on that file, and reuses it directly for the atomic swap.
    pub fn execute(&self, staging_dir: &Path, payload: &[u8]) -> Result<Option<PathBuf>, UpdateError> {
        verify_asset_bytes(payload, &self.asset)?;
        let file_name = self
            .target_binary
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .ok_or(UpdateError::InvalidAsset("destination path missing valid filename"))?;
        let tmp_path = write_verified_temp(staging_dir, file_name, payload, &self.asset)?;
        if self.auth_policy == AuthenticodePolicy::RequireOsTrusted {
            if let Err(err) = verify_file_authenticode(&tmp_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        }
        install_verified_temp_file(&tmp_path, &self.target_binary, &self.asset)
    }
}
