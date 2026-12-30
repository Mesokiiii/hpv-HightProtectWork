//! Signed release manifest schema, asset validation, and anti-downgrade policy.

use crate::updater::error::UpdateError;
use crate::updater::manifest::codec;

pub use crate::updater::manifest::semver::SemVer;

/// Maximum number of release assets permitted in a single signed manifest.
pub const MAX_ASSETS: usize = 64;
/// Maximum allowed byte length of an asset filename.
pub const MAX_ASSET_NAME_LEN: usize = 256;
/// Maximum allowed byte length of an asset URL.
pub const MAX_URL_LEN: usize = 1024;
/// Maximum allowed byte length of a release channel identifier.
pub const MAX_CHANNEL_LEN: usize = 64;

/// Signed metadata and dual cryptographic digests for a single release binary/data file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    pub size: u64,
    pub sha3_512: [u8; 64],
    pub blake3: [u8; 32],
}

impl ReleaseAsset {
    /// Validates filename hygiene, reserved device names, non-zero size, HTTPS URL, and digests.
    pub fn validate(&self) -> Result<(), UpdateError> {
        validate_asset_name(&self.name)?;
        if self.size == 0 {
            return Err(UpdateError::InvalidAsset("asset size must be non-zero"));
        }
        if self.url.is_empty() || self.url.len() > MAX_URL_LEN || !self.url.starts_with("https://") {
            return Err(UpdateError::InvalidAsset("asset URL must be bounded HTTPS"));
        }
        if self.url.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'\\' || b == b'@') {
            return Err(UpdateError::InvalidAsset("disallowed character in asset URL"));
        }
        if is_all_zero(&self.sha3_512) || is_all_zero(&self.blake3) {
            return Err(UpdateError::InvalidAsset("all-zero cryptographic digest rejected"));
        }
        Ok(())
    }
}

/// Canonical release manifest signed by the Hybrid Ed25519 + WOTS+/Merkle key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub version: SemVer,
    pub channel: String,
    pub timestamp: u64,
    pub assets: Vec<ReleaseAsset>,
    pub min_version: SemVer,
}

impl ReleaseManifest {
    /// Validates structural invariants across channel, version floor, and assets.
    pub fn validate(&self) -> Result<(), UpdateError> {
        if self.channel.is_empty() || self.channel.len() > MAX_CHANNEL_LEN {
            return Err(UpdateError::InvalidManifest("invalid channel length"));
        }
        if !self.channel.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        }) {
            return Err(UpdateError::InvalidManifest("invalid channel characters"));
        }
        if self.min_version > self.version {
            return Err(UpdateError::InvalidManifest("min_version exceeds version"));
        }
        if self.assets.len() > MAX_ASSETS {
            return Err(UpdateError::InvalidManifest("asset count exceeds limit"));
        }
        for (idx, asset) in self.assets.iter().enumerate() {
            asset.validate()?;
            if self.assets[..idx]
                .iter()
                .any(|prev| prev.name.eq_ignore_ascii_case(&asset.name))
            {
                return Err(UpdateError::InvalidManifest("duplicate asset name"));
            }
        }
        Ok(())
    }

    /// Enforces strict rollback/downgrade protection and minimum upgrade floor.
    pub fn check_upgrade_policy(&self, current_ver: SemVer) -> Result<(), UpdateError> {
        self.validate()?;
        if !self.version.is_newer_than(current_ver) {
            return Err(UpdateError::DowngradeRejected {
                current: current_ver,
                candidate: self.version,
            });
        }
        if !current_ver.is_at_least(self.min_version) {
            return Err(UpdateError::BelowMinVersion {
                current: current_ver,
                min_required: self.min_version,
            });
        }
        Ok(())
    }

    /// Finds a signed asset entry by exact filename.
    #[inline]
    pub fn find_asset(&self, name: &str) -> Option<&ReleaseAsset> {
        self.assets.iter().find(|a| a.name == name)
    }

    /// Serializes this manifest into domain-separated deterministic canonical bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, UpdateError> {
        codec::encode_manifest(self)
    }

    /// Parses domain-separated canonical bytes into a validated `ReleaseManifest`.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, UpdateError> {
        codec::decode_manifest(bytes)
    }
}

fn validate_asset_name(name: &str) -> Result<(), UpdateError> {
    if name.is_empty() || name.len() > MAX_ASSET_NAME_LEN { return Err(UpdateError::InvalidAsset("invalid asset name length")); }
    if name == "." || name == ".." || name.contains("..") { return Err(UpdateError::InvalidAsset("path traversal in asset name")); }
    if name.ends_with('.') || name.ends_with(' ') { return Err(UpdateError::InvalidAsset("trailing dot or space in asset name")); }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err(UpdateError::InvalidAsset("disallowed character in asset name"));
    }
    if is_windows_reserved_name(name) { return Err(UpdateError::InvalidAsset("reserved Windows device name rejected")); }
    Ok(())
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("");
    let b = stem.as_bytes();
    matches!(stem.to_ascii_uppercase().as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (b.len() == 4
            && (stem[..3].eq_ignore_ascii_case("COM") || stem[..3].eq_ignore_ascii_case("LPT"))
            && (b'1'..=b'9').contains(&b[3]))
}

#[inline]
fn is_all_zero(slice: &[u8]) -> bool {
    slice.iter().fold(0u8, |acc, &b| acc | b) == 0
}
