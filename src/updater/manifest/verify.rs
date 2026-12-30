//! Mandatory PQ Hybrid Signature + constant-time dual-hash (SHA3-512 + BLAKE3) verification.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::Path;

use crate::crypto::hash::{blake3_hash, sha3_512, Blake3Hasher, Sha3_512};
use crate::crypto::signatures::{HybridSignature, HybridSigningKey, HybridVerifyingKey};
use crate::lowlevel::ct::ct_eq_slice;
use crate::updater::error::UpdateError;
use crate::updater::manifest::codec::MAX_MANIFEST_BYTES;
use crate::updater::manifest::format::{ReleaseAsset, ReleaseManifest, SemVer};

const STREAM_CHUNK_BYTES: usize = 16 * 1024;

#[cfg(all(unix, any(target_os = "linux", target_os = "android"), any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0x0000_8000;
#[cfg(all(unix, any(target_os = "linux", target_os = "android"), any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64")))]
const O_NOFOLLOW: i32 = 0x0002_0000;
#[cfg(all(unix, any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
const O_NOFOLLOW: i32 = 0x0000_0100;

/// Verifies a canonical release manifest with mandatory Hybrid Ed25519 + WOTS+/Merkle PQ
/// signature AND strict anti-downgrade SemVer enforcement.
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
pub fn verify_asset_bytes(data: &[u8], expected: &ReleaseAsset) -> Result<(), UpdateError> {
    expected.validate()?;
    let actual = data.len() as u64;
    if actual != expected.size {
        return Err(UpdateError::SizeMismatch { expected: expected.size, actual });
    }
    compare_dual_hashes(&sha3_512(data), &expected.sha3_512, &blake3_hash(data), &expected.blake3)
}

/// Opens a regular file without following symlinks (`O_NOFOLLOW` on Unix) and streams
/// constant-time SHA3-512 + BLAKE3 verification in a single pass.
pub fn verify_asset_file(path: &Path, expected: &ReleaseAsset) -> Result<(), UpdateError> {
    expected.validate()?;
    let (mut file, meta_len) = open_regular_nofollow(path)?;
    if meta_len != expected.size {
        return Err(UpdateError::SizeMismatch { expected: expected.size, actual: meta_len });
    }
    let mut sha3 = Sha3_512::new();
    let mut b3 = Blake3Hasher::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut total_read = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { break; }
        let chunk = &buf[..n];
        sha3.update(chunk);
        b3.update(chunk);
        total_read = total_read
            .checked_add(n as u64)
            .ok_or(UpdateError::InvalidAsset("streamed size overflow"))?;
        if total_read > expected.size {
            return Err(UpdateError::SizeMismatch { expected: expected.size, actual: total_read });
        }
    }
    if total_read != expected.size {
        return Err(UpdateError::SizeMismatch { expected: expected.size, actual: total_read });
    }
    compare_dual_hashes(&sha3.finalize(), &expected.sha3_512, &b3.finalize(), &expected.blake3)
}

fn open_regular_nofollow(path: &Path) -> Result<(File, u64), UpdateError> {
    let pre = fs::symlink_metadata(path)?;
    if !pre.file_type().is_file() {
        return Err(UpdateError::InvalidAsset("asset path is symlink or non-regular file"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(all(unix, any(
        all(any(target_os = "linux", target_os = "android"), any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64")),
        any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"),
    )))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let post = file.metadata()?;
    if !post.file_type().is_file() {
        return Err(UpdateError::InvalidAsset("opened asset is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(UpdateError::InvalidAsset("asset file changed during open"));
        }
    }
    Ok((file, post.len()))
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
