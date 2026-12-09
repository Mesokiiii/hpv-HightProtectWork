//! Tests for SemVer anti-downgrade policy and PQ Hybrid (Ed25519 + WOTS+/Merkle) manifests.

use crate::crypto::signatures::{HybridSignature, HybridSigningKey};
use crate::updater::manifest::format::SemVer;
use crate::updater::manifest::verify::{sign_manifest, verify_manifest};
use crate::updater::tests::helpers::{make_asset, make_manifest};
use crate::updater::UpdateError;

#[test]
fn semver_ordering_and_downgrade_rejection() {
    let v1 = SemVer::parse("v1.2.3").unwrap();
    let v2 = SemVer::parse("1.2.4").unwrap();
    let v3 = SemVer::parse("2.0.0").unwrap();
    assert!(v2.is_newer_than(v1));
    assert!(v3.is_newer_than(v2));
    assert!(!v1.is_newer_than(v1));
    assert!(!v1.is_newer_than(v2));
    assert!(SemVer::parse("1.2").is_err());
    assert!(SemVer::parse("1.2.3.4").is_err());
    assert!(SemVer::parse("1.2.beta").is_err());

    let sk = HybridSigningKey::from_seed(&[0x11; 32]);
    let vk = sk.verifying_key();
    let asset = make_asset("xray-windows-64.exe", b"core-bin-v2");
    let manifest = make_manifest(SemVer(2, 0, 0), SemVer(1, 0, 0), asset);
    let (canonical, sig) = sign_manifest(&manifest, &sk).unwrap();

    // Rejects same-version replay and rollback downgrades.
    assert_eq!(
        verify_manifest(&canonical, &sig, &vk, SemVer(2, 0, 0)),
        Err(UpdateError::DowngradeRejected {
            current: SemVer(2, 0, 0),
            candidate: SemVer(2, 0, 0),
        })
    );
    assert_eq!(
        verify_manifest(&canonical, &sig, &vk, SemVer(2, 1, 0)),
        Err(UpdateError::DowngradeRejected {
            current: SemVer(2, 1, 0),
            candidate: SemVer(2, 0, 0),
        })
    );
    // Rejects current version below manifest min_version floor.
    assert_eq!(
        verify_manifest(&canonical, &sig, &vk, SemVer(0, 9, 9)),
        Err(UpdateError::BelowMinVersion {
            current: SemVer(0, 9, 9),
            min_required: SemVer(1, 0, 0),
        })
    );
}

#[test]
fn hybrid_ed25519_pq_manifest_sign_verify_and_single_bit_tamper() {
    let sk = HybridSigningKey::from_seed(&[0x22; 32]);
    let vk = sk.verifying_key();
    let rogue_vk = HybridSigningKey::from_seed(&[0x99; 32]).verifying_key();
    let asset = make_asset("xray-windows-64.exe", b"signed-payload-bytes");
    let manifest = make_manifest(SemVer(2, 1, 0), SemVer(1, 5, 0), asset);
    let (canonical, sig) = sign_manifest(&manifest, &sk).unwrap();

    let verified = verify_manifest(&canonical, &sig, &vk, SemVer(2, 0, 0)).unwrap();
    assert_eq!(verified, manifest);

    // Untrusted verifying key rejected.
    assert_eq!(
        verify_manifest(&canonical, &sig, &rogue_vk, SemVer(2, 0, 0)),
        Err(UpdateError::InvalidSignature)
    );

    // Single-bit flip in canonical manifest bytes rejected.
    let mut bad_bytes = canonical.clone();
    bad_bytes[12] ^= 0x01;
    assert_eq!(
        verify_manifest(&bad_bytes, &sig, &vk, SemVer(2, 0, 0)),
        Err(UpdateError::InvalidSignature)
    );

    // Single-bit flip in Ed25519 half of hybrid signature rejected.
    let mut ed_sig_bytes = sig.to_bytes();
    ed_sig_bytes[0] ^= 0x01;
    let bad_ed = HybridSignature::from_bytes(&ed_sig_bytes).unwrap();
    assert_eq!(
        verify_manifest(&canonical, &bad_ed, &vk, SemVer(2, 0, 0)),
        Err(UpdateError::InvalidSignature)
    );

    // Single-bit flip in WOTS+/Merkle PQ half of hybrid signature rejected.
    let mut pq_sig_bytes = sig.to_bytes();
    pq_sig_bytes[128] ^= 0x80;
    let bad_pq = HybridSignature::from_bytes(&pq_sig_bytes).unwrap();
    assert_eq!(
        verify_manifest(&canonical, &bad_pq, &vk, SemVer(2, 0, 0)),
        Err(UpdateError::InvalidSignature)
    );
}
