//! Mandatory PQ Hybrid Signature + constant-time dual-hash (SHA3-512 + BLAKE3) verification.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::crypto::hash::{blake3_hash, sha3_512, Blake3Hasher, Sha3_512};
use crate::crypto::signatures::{HybridSignature, HybridSigningKey, HybridVerifyingKey};
use crate::lowlevel::ct::ct_eq_slice;
use crate::updater::error::UpdateError;
use crate::updater::manifest::codec::MAX_MANIFEST_BYTES;
use crate::updater::manifest::format::{ReleaseAsset, ReleaseManifest, SemVer};

/// L1d-friendly stack streaming chunk size for disk asset dual-hashing.
const STREAM_CHUNK_BYTES: usize = 16 * 1024;

/// Verifies a canonical release manifest with mandatory Hybrid Ed25519 + WOTS+/Merkle PQ
/// signature AND strict anti-downgrade SemVer enforcement.
///
/// Follows the Cryptographic Doom Principle: verifies BOTH signatures BEFORE parsing
/// untrusted manifest bytes.
pub fn verify_manifest(
    canonical_bytes: &[u8],
    sig: &HybridSignature,
    trusted_vk: &HybridVerifyingKey,
    current_ver: SemVer,
) -> Result<ReleaseManifest, UpdateError> {
    if canonical_bytes.is_empty() || canonical_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::InvalidManifest("manifest byte length out of bounds"));
    }
    if !trusted_vk.verify(canonical_bytes, sig) {
        return Err(UpdateError::InvalidSignature);
    }
    let manifest = ReleaseManifest::from_canonical_bytes(canonical_bytes)?;
    manifest.check_upgrade_policy(current_ver)?;
    Ok(manifest)
}

/// Encodes and signs a `ReleaseManifest` using the Hybrid Ed25519 + WOTS+/Merkle signing key.
pub fn sign_manifest(
    manifest: &ReleaseManifest,
    sk: &HybridSigningKey,
) -> Result<(Vec<u8>, HybridSignature), UpdateError> {
    let canonical = manifest.to_canonical_bytes()?;
    let sig = sk.sign(&canonical).map_err(|_| UpdateError::InvalidSignature)?;
    Ok((canonical, sig))
}

/// Computes both `(SHA3-512, BLAKE3)` digests for an asset payload.
#[inline]
pub fn compute_asset_digests(data: &[u8]) -> ([u8; 64], [u8; 32]) {
    (sha3_512(data), blake3_hash(data))
}

/// Verifies exact asset length AND constant-time dual hashes (SHA3-512 + BLAKE3).
///
/// Both cryptographic digests are unconditionally computed and compared in constant time
/// via [`ct_eq_slice`] before returning.
pub fn verify_asset_bytes(data: &[u8], expected: &ReleaseAsset) -> Result<(), UpdateError> {
    expected.validate()?;
    let actual = data.len() as u64;
    if actual != expected.size {
        return Err(UpdateError::SizeMismatch {
            expected: expected.size,
            actual,
        });
    }
    let got_sha3 = sha3_512(data);
    let got_blake3 = blake3_hash(data);
    compare_dual_hashes(&got_sha3, &expected.sha3_512, &got_blake3, &expected.blake3)
}

/// Streams a staged file from disk in cache-friendly chunks, verifying exact length and
/// constant-time SHA3-512 + BLAKE3 digests in a single zero-allocation pass.
pub fn verify_asset_file(path: &Path, expected: &ReleaseAsset) -> Result<(), UpdateError> {
    expected.validate()?;
    let mut file = File::open(path)?;
    let meta_len = file.metadata()?.len();
    if meta_len != expected.size {
        return Err(UpdateError::SizeMismatch {
            expected: expected.size,
            actual: meta_len,
        });
    }
    let mut sha3 = Sha3_512::new();
    let mut b3 = Blake3Hasher::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut total_read = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        sha3.update(chunk);
        b3.update(chunk);
        total_read = total_read
            .checked_add(n as u64)
            .ok_or(UpdateError::InvalidAsset("streamed size overflow"))?;
        if total_read > expected.size {
            return Err(UpdateError::SizeMismatch {
                expected: expected.size,
                actual: total_read,
            });
        }
    }
    if total_read != expected.size {
        return Err(UpdateError::SizeMismatch {
            expected: expected.size,
            actual: total_read,
        });
    }
    let got_sha3 = sha3.finalize();
    let got_blake3 = b3.finalize();
    compare_dual_hashes(&got_sha3, &expected.sha3_512, &got_blake3, &expected.blake3)
}

#[inline]
fn compare_dual_hashes(
    got_sha3: &[u8; 64],
    exp_sha3: &[u8; 64],
    got_blake3: &[u8; 32],
    exp_blake3: &[u8; 32],
) -> Result<(), UpdateError> {
    let sha3_ok = ct_eq_slice(got_sha3, exp_sha3);
    let blake3_ok = ct_eq_slice(got_blake3, exp_blake3);
    if !(sha3_ok & blake3_ok) {
        return Err(UpdateError::HashMismatch { sha3_ok, blake3_ok });
    }
    Ok(())
}
