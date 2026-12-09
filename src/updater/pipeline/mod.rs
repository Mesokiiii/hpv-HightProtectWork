//! End-to-end post-quantum hybrid-signed auto-update verification and safe staging pipeline.

pub mod bin_format;
pub mod checker;
pub mod download;
pub mod envelope;
pub mod fetch;
#[cfg(not(windows))]
mod fetch_unix;
pub mod staging_exec;
pub mod state;
pub mod trust;
pub mod url_guard;

#[cfg(test)]
mod tests;

pub use checker::{
    check_manifest_url, encode_signed_manifest, pack_signed_manifest,
    verify_and_decode_manifest_offline, verify_signed_manifest_offline, MAX_SIGNED_MANIFEST_BYTES,
    SIGNED_MANIFEST_MAGIC,
};
pub use download::{download_and_stage_update, DownloadedUpdate};
pub use fetch::MAX_ASSET_DOWNLOAD_BYTES;
pub use staging_exec::{
    prepare_safe_apply, verify_and_stage_artifact, verify_binary_format, StagedArtifact,
};
pub use state::{
    current_app_semver, UpdateStage, UpdateTrustAnchor, VerifiedUpdateInfo, DEFAULT_ALLOWED_HOSTS,
    DEFAULT_MANIFEST_URL, PINNED_RELEASE_PUBKEY,
};
pub use url_guard::{validate_https_url, ValidatedHttpsUrl};
