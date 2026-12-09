//! Post-quantum hybrid-signed auto-updater and independent core/geodata manager.
//!
//! Eliminates Content-Length-only update vulnerabilities by enforcing:
//! - Mandatory Hybrid Ed25519 + WOTS+/Merkle PQ signatures on canonical release manifests
//! - Strict SemVer anti-downgrade and minimum-version floor checks
//! - Constant-time dual-hash (`SHA3-512` + `BLAKE3`) verification in RAM and on disk
//! - Strict HTTPS GitHub upstream allowlist for core binaries and geodata rules
//! - Atomic `.tmp` -> `.prev` staging with automatic health-check rollback

pub mod core_mgr;
pub mod error;
pub mod manifest;
pub mod pipeline;
pub mod self_upd;

#[cfg(test)]
mod tests;

pub use error::UpdateError;
pub use pipeline::{
    check_manifest_url, current_app_semver, encode_signed_manifest, pack_signed_manifest,
    prepare_safe_apply, verify_and_decode_manifest_offline, verify_and_stage_artifact,
    verify_binary_format, verify_signed_manifest_offline, StagedArtifact, UpdateStage,
    UpdateTrustAnchor, VerifiedUpdateInfo,
};
