//! Serde JSON DTOs for sandboxed themes and PQ hybrid-signed update verification.

use new_hpw::updater::pipeline::{UpdateStage, VerifiedUpdateInfo};
use serde::{Deserialize, Serialize};

/// Sandboxed theme entry displayed in the UI theme selector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeItem {
    pub id: String,
    pub name: String,
    pub builtin: bool,
    pub stylesheet_url: String,
}

/// Response returned after switching, installing, or removing a theme.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeSwitchResult {
    pub ok: bool,
    pub active_theme: String,
    pub stylesheet_url: String,
    pub themes: Vec<ThemeItem>,
    pub message: String,
}

/// Base64-encoded theme asset passed to `install_theme_bundle`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ThemeAssetInput {
    pub path: String,
    #[serde(alias = "dataBase64")]
    pub data_base64: String,
}

/// Post-quantum hybrid-signed update verification badge state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqUpdatePayload {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub verified: bool,
    pub ed25519_ok: bool,
    pub pq_sig_ok: bool,
    pub sha3_512_ok: bool,
    pub blake3_ok: bool,
    pub release_notes: String,
    pub status_message: String,
}

impl PqUpdatePayload {
    /// Constructs a baseline idle payload before any manifest check runs.
    pub fn idle(current_version: &str) -> Self {
        Self {
            current_version: current_version.to_owned(),
            latest_version: None,
            update_available: false,
            verified: false,
            ed25519_ok: false,
            pq_sig_ok: false,
            sha3_512_ok: false,
            blake3_ok: false,
            release_notes: String::new(),
            status_message: "Ready (Ed25519 + WOTS+/Merkle PQ anchor armed)".to_owned(),
        }
    }

    /// Maps a cryptographically verified pipeline snapshot into the UI DTO.
    pub fn from_verified(info: VerifiedUpdateInfo) -> Self {
        let update_available = matches!(
            info.stage,
            UpdateStage::Available | UpdateStage::StagedVerified
        );
        let has_hashes = info.dual_hash_verified
            || (!info.sha3_512_prefix.is_empty() && !info.blake3_prefix.is_empty());
        let notes = if !info.sha3_512_prefix.is_empty() {
            format!(
                "SHA3-512: {}.. | BLAKE3: {}.. | Size: {} B",
                info.sha3_512_prefix, info.blake3_prefix, info.artifact_size
            )
        } else {
            info.detail.clone()
        };
        Self {
            current_version: info.current_version,
            latest_version: info.available_version,
            update_available,
            verified: info.pq_signature_verified,
            ed25519_ok: info.pq_signature_verified,
            pq_sig_ok: info.pq_signature_verified,
            sha3_512_ok: info.pq_signature_verified && has_hashes,
            blake3_ok: info.pq_signature_verified && has_hashes,
            release_notes: notes,
            status_message: info.detail,
        }
    }
}
