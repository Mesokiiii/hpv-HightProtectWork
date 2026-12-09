//! End-to-end post-quantum signed auto-update pipeline unit tests.

use core::sync::atomic::{AtomicU64, Ordering};
use std::fs;
use std::path::PathBuf;

use crate::crypto::signatures::{HybridSigningKey, HYBRID_SIG_LEN};
use crate::updater::error::UpdateError;
use crate::updater::manifest::format::{ReleaseAsset, ReleaseManifest, SemVer};
use crate::updater::manifest::verify::compute_asset_digests;
use crate::updater::pipeline::{
    check_manifest_url, encode_signed_manifest, prepare_safe_apply,
    verify_and_decode_manifest_offline, verify_and_stage_artifact, verify_binary_format,
    verify_signed_manifest_offline, UpdateStage, UpdateTrustAnchor,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_stage_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("new_hpw_pipe_{tag}_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn synthetic_pe64_x64(machine: u16) -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0..2].copy_from_slice(b"MZ");
    b[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    b[0x80 + 24..0x80 + 26].copy_from_slice(&0x020Bu16.to_le_bytes());
    b
}

fn synthetic_elf64_x64(with_interp: bool) -> Vec<u8> {
    let mut b = vec![0u8; 256];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[18..20].copy_from_slice(&0x003Eu16.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&(if with_interp { 2u16 } else { 1u16 }).to_le_bytes());
    b[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    if with_interp {
        b[120..124].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
    }
    b
}

fn build_manifest(ver: SemVer, min_ver: SemVer, name: &str, url: &str, bin: &[u8]) -> ReleaseManifest {
    let (sha3_512, blake3) = compute_asset_digests(bin);
    ReleaseManifest {
        version: ver,
        channel: "stable".to_owned(),
        timestamp: 1_765_190_400,
        assets: vec![ReleaseAsset {
            name: name.to_owned(), url: url.to_owned(), size: bin.len() as u64, sha3_512, blake3,
        }],
        min_version: min_ver,
    }
}

#[test]
fn pq_signed_manifest_verify_and_single_bit_tamper_rejected() {
    let sk = HybridSigningKey::from_seed(&[0x42; 32]);
    let trust = UpdateTrustAnchor::new(sk.verifying_key(), SemVer(0, 1, 0));
    let bin = synthetic_pe64_x64(0x8664);
    let url = "https://github.com/hpw-net/new_hpw/releases/download/v0.2.0/hpw-windows-x64.exe";
    let manifest = build_manifest(SemVer(0, 2, 0), SemVer(0, 1, 0), "hpw-windows-x64.exe", url, &bin);
    let raw = encode_signed_manifest(&manifest, &sk).unwrap();

    let info = verify_signed_manifest_offline(&raw, &trust).unwrap();
    assert_eq!((info.stage, info.pq_signature_verified, info.dual_hash_verified), (UpdateStage::Available, true, false));
    assert_eq!((info.current_version.as_str(), info.available_version.as_deref()), ("0.1.0", Some("0.2.0")));
    assert_eq!((info.artifact_url.as_deref(), info.artifact_size), (Some(url), bin.len() as u64));
    assert_eq!((info.sha3_512_prefix.len(), info.blake3_prefix.len()), (16, 16));

    // Same version reports UpToDate; pinned default anchor fails closed on non-release key.
    let same = verify_signed_manifest_offline(&raw, &UpdateTrustAnchor::new(sk.verifying_key(), SemVer(0, 2, 0))).unwrap();
    assert_eq!((same.stage, same.pq_signature_verified, same.available_version), (UpdateStage::UpToDate, true, None));
    assert_eq!(verify_signed_manifest_offline(&raw, &UpdateTrustAnchor::default_pinned()), Err(UpdateError::InvalidSignature));

    // 1-bit tamper in manifest body, Ed25519 signature, and WOTS+/Merkle PQ signature.
    let sig_off = raw.len() - HYBRID_SIG_LEN;
    for flip_idx in [16usize, sig_off + 3, sig_off + 64 + 77] {
        let mut tampered = raw.clone();
        tampered[flip_idx] ^= 0x01;
        assert_eq!(verify_signed_manifest_offline(&tampered, &trust), Err(UpdateError::InvalidSignature));
    }
}

#[test]
fn rejects_semver_downgrade_and_disallowed_or_http_urls() {
    let sk = HybridSigningKey::from_seed(&[0x55; 32]);
    let trust = UpdateTrustAnchor::new(sk.verifying_key(), SemVer(0, 1, 0));
    let bin = synthetic_elf64_x64(false);
    let ok_url = "https://objects.githubusercontent.com/release/hpw-linux-x64";

    let raw_down = encode_signed_manifest(&build_manifest(SemVer(0, 0, 9), SemVer(0, 0, 1), "hpw-linux-x64", ok_url, &bin), &sk).unwrap();
    assert_eq!(
        verify_signed_manifest_offline(&raw_down, &trust),
        Err(UpdateError::DowngradeRejected { current: SemVer(0, 1, 0), candidate: SemVer(0, 0, 9) })
    );

    let raw_evil = encode_signed_manifest(&build_manifest(SemVer(0, 2, 0), SemVer(0, 1, 0), "app.exe", "https://evil.example/app.exe", &bin), &sk).unwrap();
    assert!(matches!(verify_signed_manifest_offline(&raw_evil, &trust), Err(UpdateError::DisallowedUrl(_))));
    assert!(matches!(check_manifest_url("http://github.com/hpw-net/new_hpw/manifest.bin", &trust), Err(UpdateError::DisallowedUrl(_))));
    assert!(matches!(check_manifest_url("https://evil.example/app.exe", &trust), Err(UpdateError::DisallowedUrl(_))));
}

#[test]
fn stages_verified_pe64_and_static_elf64_and_rejects_tamper_or_bad_format() {
    let sk = HybridSigningKey::from_seed(&[0x77; 32]);
    let trust = UpdateTrustAnchor::new(sk.verifying_key(), SemVer(0, 1, 0));
    let dir = temp_stage_dir("stage");
    let url = "https://releases.githubusercontent.com/v0.2.0/bin";

    for (name, bin, expected_fmt) in [
        ("hpw-win-x64.exe", synthetic_pe64_x64(0x8664), "PE64"),
        ("hpw-linux-x64", synthetic_elf64_x64(false), "ELF64"),
    ] {
        assert_eq!(verify_binary_format(&bin), Ok(expected_fmt));
        let raw = encode_signed_manifest(&build_manifest(SemVer(0, 2, 0), SemVer(0, 1, 0), name, url, &bin), &sk).unwrap();
        let (verified, _) = verify_and_decode_manifest_offline(&raw, &trust).unwrap();
        let staged = verify_and_stage_artifact(&verified, 0, &bin, &dir).unwrap();
        assert!(staged.path.ends_with(format!("{name}.staged")) && staged.path.exists());
        assert!(!dir.join(format!("{name}.tmp")).exists() && staged.version == SemVer(0, 2, 0));

        let mut flipped = bin.clone();
        flipped[10] ^= 0x80;
        assert!(matches!(
            verify_and_stage_artifact(&verified, 0, &flipped, &dir),
            Err(UpdateError::HashMismatch { sha3_ok: false, blake3_ok: false })
        ));
    }

    let html = b"<!DOCTYPE html><html><body>404 Not Found - GitHub error page padding</body></html>";
    for bad in [html.as_slice(), b"MZshort", &synthetic_pe64_x64(0x014C), &synthetic_elf64_x64(true)] {
        let m = build_manifest(SemVer(0, 2, 0), SemVer(0, 1, 0), "bad.bin", url, bad);
        assert!(matches!(verify_and_stage_artifact(&m, 0, bad, &dir), Err(UpdateError::AuthenticodeFailed(_))));
    }
    assert!(prepare_safe_apply(&dir, true).unwrap().contains("Network heal (dry-run)"));
    let _ = fs::remove_dir_all(&dir);
}
