//! Lifecycle state types and cryptographically attested status snapshots.

use core::fmt;

use crate::updater::manifest::format::SemVer;

pub use super::trust::{
    current_app_semver, UpdateTrustAnchor, DEFAULT_ALLOWED_HOSTS, DEFAULT_MANIFEST_URL,
    PINNED_RELEASE_PUBKEY,
};

/// Lifecycle stage of the post-quantum signed auto-update pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateStage {
    Idle,
    Checking,
    UpToDate,
    Available,
    StagedVerified,
    Applied,
    RolledBack,
    Failed,
}

impl UpdateStage {
    /// Returns a stable lowercase snake_case identifier for IPC, JSON, and logs.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Checking => "checking",
            Self::UpToDate => "up_to_date",
            Self::Available => "available",
            Self::StagedVerified => "staged_verified",
            Self::Applied => "applied",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for UpdateStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Cryptographically attested status snapshot produced by the update pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpdateInfo {
    pub current_version: String,
    pub available_version: Option<String>,
    pub stage: UpdateStage,
    pub pq_signature_verified: bool,
    pub dual_hash_verified: bool,
    pub artifact_url: Option<String>,
    pub artifact_size: u64,
    pub sha3_512_prefix: String,
    pub blake3_prefix: String,
    pub detail: String,
}

impl VerifiedUpdateInfo {
    /// Constructs an idle baseline snapshot for `current_version`.
    pub fn idle(current_version: SemVer) -> Self {
        Self {
            current_version: current_version.to_string(),
            available_version: None,
            stage: UpdateStage::Idle,
            pq_signature_verified: false,
            dual_hash_verified: false,
            artifact_url: None,
            artifact_size: 0,
            sha3_512_prefix: String::new(),
            blake3_prefix: String::new(),
            detail: "no update check performed yet".to_owned(),
        }
    }

    /// Constructs a failure snapshot with zero cryptographic trust assertions.
    pub fn failed(current_version: SemVer, detail: impl Into<String>) -> Self {
        Self {
            current_version: current_version.to_string(),
            available_version: None,
            stage: UpdateStage::Failed,
            pq_signature_verified: false,
            dual_hash_verified: false,
            artifact_url: None,
            artifact_size: 0,
            sha3_512_prefix: String::new(),
            blake3_prefix: String::new(),
            detail: detail.into(),
        }
    }
}

/// Formats the first 8 bytes of a digest as 16 lowercase hex chars on the stack.
pub(crate) fn hex_prefix_8(digest: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 16];
    for (i, &b) in digest.iter().take(8).enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    let len = digest.len().min(8) * 2;
    core::str::from_utf8(&out[..len]).unwrap_or("").to_owned()
}
