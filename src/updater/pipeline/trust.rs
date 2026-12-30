//! Pinned hybrid Ed25519 + WOTS+/Merkle trust anchor and HTTPS host allowlist.

use crate::crypto::signatures::ed25519::Ed25519Public;
use crate::crypto::signatures::hashbased::PqHashPublic;
use crate::crypto::signatures::{HybridVerifyingKey, HYBRID_PK_LEN};
use crate::updater::error::UpdateError;
use crate::updater::manifest::format::SemVer;

/// Default HTTPS host allowlist permitted for signed release manifests and binary assets.
pub const DEFAULT_ALLOWED_HOSTS: [&str; 4] = [
    "github.com",
    "objects.githubusercontent.com",
    "releases.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Default official HTTPS URL for the latest hybrid-signed release manifest.
pub const DEFAULT_MANIFEST_URL: &str =
    "https://github.com/Mesokiiii/hpv-HightProtectWork/releases/latest/download/manifest.nhpwsig";

/// Pinned offline release verifying key bytes (`32` Ed25519 || `64` WOTS+/Merkle PQ).
///
/// Only the public verifying key is embedded in binaries; the signing seed is kept offline.
pub const PINNED_RELEASE_PUBKEY: [u8; HYBRID_PK_LEN] = [
    // Ed25519 public key (32B)
    0x0F, 0x6D, 0x6F, 0xAA, 0x2B, 0xE8, 0x88, 0xD7, 0x2B, 0x3D, 0xC1, 0x80, 0x0D, 0xD3, 0x21, 0x98,
    0x5C, 0x87, 0xAA, 0xFD, 0x53, 0x08, 0x18, 0xF9, 0xE2, 0x8A, 0xE4, 0x0A, 0xCF, 0x92, 0xC8, 0xD0,
    // PQ Merkle root (32B)
    0x36, 0xA4, 0x8B, 0x42, 0xB3, 0x3E, 0xA4, 0x2C, 0x8A, 0xC2, 0x1B, 0x7F, 0x3D, 0x79, 0x18, 0xA1,
    0x5A, 0x97, 0x9F, 0x44, 0x4F, 0x75, 0xBC, 0xA5, 0x7F, 0x23, 0x68, 0xB6, 0xE1, 0x4F, 0xAD, 0xDB,
    // PQ WOTS+ seed (32B)
    0x70, 0xCF, 0x32, 0xAF, 0x2D, 0x71, 0x3A, 0x6F, 0x41, 0x57, 0x20, 0xFE, 0x35, 0x25, 0x48, 0x9C,
    0x33, 0x00, 0x54, 0x29, 0x93, 0x82, 0x64, 0x53, 0x29, 0xDA, 0xDF, 0x1D, 0x47, 0x48, 0xA2, 0xC2,
];

/// Parses the compiled crate version into a strict [`SemVer`] (falling back to `0.1.0`).
#[inline]
pub fn current_app_semver() -> SemVer {
    SemVer::parse(env!("CARGO_PKG_VERSION")).unwrap_or(SemVer(0, 1, 0))
}

/// Pinned hybrid Ed25519 + WOTS+/Merkle trust anchor and HTTPS host allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateTrustAnchor {
    pub verifying_key: HybridVerifyingKey,
    pub current_version: SemVer,
    pub allowed_hosts: Vec<String>,
    pub expected_channel: Option<String>,
}

impl UpdateTrustAnchor {
    /// Returns the compiled application semantic version (`env!("CARGO_PKG_VERSION")`).
    #[inline]
    pub fn current_app_semver() -> SemVer {
        current_app_semver()
    }

    /// Creates a trust anchor with the default official GitHub HTTPS host allowlist.
    pub fn new(verifying_key: HybridVerifyingKey, current_version: SemVer) -> Self {
        Self {
            verifying_key,
            current_version,
            allowed_hosts: DEFAULT_ALLOWED_HOSTS.iter().map(|&h| h.to_owned()).collect(),
            expected_channel: None,
        }
    }

    /// Creates a trust anchor with an explicit HTTPS host allowlist.
    pub fn with_allowed_hosts(
        verifying_key: HybridVerifyingKey,
        current_version: SemVer,
        allowed_hosts: Vec<String>,
    ) -> Self {
        Self { verifying_key, current_version, allowed_hosts, expected_channel: None }
    }

    /// Restricts accepted manifests to a specific release channel (e.g. `"stable"`).
    pub fn with_expected_channel(mut self, channel: impl Into<String>) -> Self {
        self.expected_channel = Some(channel.into());
        self
    }

    /// Constructs a trust anchor from a 96-byte serialized [`HybridVerifyingKey`].
    pub fn from_key_bytes(
        pk_bytes: &[u8; HYBRID_PK_LEN],
        current_version: SemVer,
    ) -> Result<Self, UpdateError> {
        let vk = HybridVerifyingKey::from_bytes(pk_bytes)
            .map_err(|_| UpdateError::InvalidSignature)?;
        Ok(Self::new(vk, current_version))
    }

    /// Constructs a trust anchor directly from raw Ed25519 (32B) and PQ (64B) public keys.
    pub fn from_parts(ed25519_pubkey: [u8; 32], pq_pubkey: [u8; 64], current_version: SemVer) -> Self {
        let vk = HybridVerifyingKey {
            ed25519: Ed25519Public(ed25519_pubkey),
            pq: PqHashPublic(pq_pubkey),
        };
        Self::new(vk, current_version)
    }

    /// Returns the compile-time pinned trust anchor for the running application version.
    pub fn default_pinned() -> Self {
        Self::default_pinned_for(current_app_semver())
    }

    /// Returns the compile-time pinned trust anchor for an explicit `current_version`.
    pub fn default_pinned_for(current_version: SemVer) -> Self {
        let mut ed = [0u8; 32];
        let mut pq = [0u8; 64];
        ed.copy_from_slice(&PINNED_RELEASE_PUBKEY[..32]);
        pq.copy_from_slice(&PINNED_RELEASE_PUBKEY[32..]);
        Self::from_parts(ed, pq, current_version).with_expected_channel("stable")
    }

    /// Returns the pinned 32-byte Ed25519 public key.
    #[inline]
    pub const fn ed25519_pubkey(&self) -> [u8; 32] {
        self.verifying_key.ed25519.0
    }

    /// Returns the pinned 32-byte post-quantum WOTS+/Merkle root.
    #[inline]
    pub fn pq_merkle_root(&self) -> [u8; 32] {
        let mut root = [0u8; 32];
        root.copy_from_slice(&self.verifying_key.pq.0[..32]);
        root
    }

    /// Returns `true` iff `host` matches an allowlisted host (ASCII case-insensitive).
    #[inline]
    pub fn is_host_allowed(&self, host: &str) -> bool {
        !host.is_empty() && self.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
    }
}
