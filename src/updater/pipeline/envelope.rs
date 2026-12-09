//! Domain-separated wire envelope for Hybrid Ed25519 + WOTS+/Merkle signed manifests.

use crate::crypto::signatures::{HybridSignature, HybridSigningKey, HYBRID_SIG_LEN};
use crate::updater::error::UpdateError;
use crate::updater::manifest::format::ReleaseManifest;
use crate::updater::manifest::verify::sign_manifest;
use crate::updater::pipeline::fetch::MAX_SIGNED_MANIFEST_BYTES;

/// Domain-separated envelope magic header for signed manifest bundles (`NHPWSIG1`).
pub const SIGNED_MANIFEST_MAGIC: [u8; 8] = *b"NHPWSIG1";
const ENVELOPE_HDR_LEN: usize = 8 + 4;

/// Packs canonical manifest bytes and a [`HybridSignature`] into a bounded wire envelope.
pub fn pack_signed_manifest(
    canonical_bytes: &[u8],
    sig: &HybridSignature,
) -> Result<Vec<u8>, UpdateError> {
    if canonical_bytes.is_empty() {
        return Err(UpdateError::InvalidManifest("canonical manifest is empty"));
    }
    let total = ENVELOPE_HDR_LEN
        .checked_add(canonical_bytes.len())
        .and_then(|n| n.checked_add(HYBRID_SIG_LEN))
        .ok_or(UpdateError::InvalidManifest("signed manifest length overflow"))?;
    if total > MAX_SIGNED_MANIFEST_BYTES {
        return Err(UpdateError::InvalidManifest("signed manifest exceeds 256 KiB cap"));
    }
    let body_len = u32::try_from(canonical_bytes.len())
        .map_err(|_| UpdateError::InvalidManifest("manifest body length overflow"))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&SIGNED_MANIFEST_MAGIC);
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(canonical_bytes);
    out.extend_from_slice(&sig.to_bytes());
    Ok(out)
}

/// Encodes and signs a [`ReleaseManifest`] with Hybrid Ed25519 + WOTS+/Merkle into a wire bundle.
pub fn encode_signed_manifest(
    manifest: &ReleaseManifest,
    sk: &HybridSigningKey,
) -> Result<Vec<u8>, UpdateError> {
    let (canonical, sig) = sign_manifest(manifest, sk)?;
    pack_signed_manifest(&canonical, &sig)
}

/// Validates envelope framing and extracts `(canonical_bytes, HybridSignature)` prior to parsing.
pub(crate) fn split_signed_manifest(raw: &[u8]) -> Result<(&[u8], HybridSignature), UpdateError> {
    if raw.len() > MAX_SIGNED_MANIFEST_BYTES {
        return Err(UpdateError::InvalidManifest("signed manifest exceeds 256 KiB cap"));
    }
    if raw.len() < ENVELOPE_HDR_LEN + 1 + HYBRID_SIG_LEN {
        return Err(UpdateError::InvalidManifest("signed manifest truncated"));
    }
    if raw[..8] != SIGNED_MANIFEST_MAGIC {
        return Err(UpdateError::InvalidManifest("bad signed manifest envelope magic"));
    }
    let body_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let sig_start = ENVELOPE_HDR_LEN
        .checked_add(body_len)
        .ok_or(UpdateError::InvalidManifest("signed manifest body length overflow"))?;
    if body_len == 0 || sig_start.checked_add(HYBRID_SIG_LEN) != Some(raw.len()) {
        return Err(UpdateError::InvalidManifest("signed manifest length mismatch"));
    }
    let sig = HybridSignature::from_bytes(&raw[sig_start..])
        .map_err(|_| UpdateError::InvalidSignature)?;
    Ok((&raw[ENVELOPE_HDR_LEN..sig_start], sig))
}
