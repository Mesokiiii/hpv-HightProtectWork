//! Shared test fixtures for signed manifests, synthetic PE64 binaries, and temp directories.

use core::sync::atomic::{AtomicU64, Ordering};
use std::fs;
use std::path::PathBuf;

use crate::updater::manifest::format::{ReleaseAsset, ReleaseManifest, SemVer};
use crate::updater::manifest::verify::compute_asset_digests;

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn temp_test_dir(tag: &str) -> PathBuf {
    let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "new_hpw_upd_{}_{}_{}",
        tag,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn make_asset(name: &str, payload: &[u8]) -> ReleaseAsset {
    let (sha3_512, blake3) = compute_asset_digests(payload);
    ReleaseAsset {
        name: name.to_owned(),
        url: format!("https://github.com/XTLS/Xray-core/releases/download/v2.0.0/{name}"),
        size: payload.len() as u64,
        sha3_512,
        blake3,
    }
}

pub fn make_manifest(version: SemVer, min_version: SemVer, asset: ReleaseAsset) -> ReleaseManifest {
    ReleaseManifest {
        version,
        channel: "stable".to_owned(),
        timestamp: 1_765_190_400,
        assets: vec![asset],
        min_version,
    }
}

pub fn synthetic_pe64(with_cert: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    buf[0..2].copy_from_slice(b"MZ");
    buf[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    buf[0x80..0x84].copy_from_slice(b"PE\0\0");
    let opt = 0x80 + 24;
    buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    if with_cert {
        buf[opt + 144..opt + 148].copy_from_slice(&400u32.to_le_bytes());
        buf[opt + 148..opt + 152].copy_from_slice(&64u32.to_le_bytes());
        buf[400..404].copy_from_slice(&64u32.to_le_bytes());
        buf[404..406].copy_from_slice(&0x0200u16.to_le_bytes());
        buf[406..408].copy_from_slice(&0x0002u16.to_le_bytes());
    }
    buf
}
