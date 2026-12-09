//! Integration tests for atomic staging, `.prev` backup, self-update plan, and rollback.

use std::fs;

use crate::crypto::signatures::HybridSigningKey;
use crate::updater::core_mgr::staging::stage_verified_artifact;
use crate::updater::manifest::format::SemVer;
use crate::updater::manifest::verify::sign_manifest;
use crate::updater::self_upd::apply::{UpdatePlan, UpdateStep};
use crate::updater::self_upd::authenticode::{inspect_pe_authenticode, AuthenticodePolicy};
use crate::updater::self_upd::rollback::{
    backup_path_for, cleanup_backup, rollback_if_unhealthy, rollback_previous, RollbackOutcome,
};
use crate::updater::tests::helpers::{make_asset, make_manifest, synthetic_pe64, temp_test_dir};
use crate::updater::UpdateError;

#[test]
fn atomic_staging_creates_prev_backup_and_rollback_restores_original() {
    let root = temp_test_dir("stage_rollback");
    let staging = root.join("staging");
    let target = root.join("bin").join("xray.exe");
    fs::create_dir_all(target.parent().unwrap()).unwrap();

    let old_bin = b"old-xray-v1.8.0-binary";
    let new_bin = b"new-xray-v1.8.24-verified-binary";
    fs::write(&target, old_bin).unwrap();

    // Tampered payload rejected BEFORE modifying target on disk.
    let asset = make_asset("xray.exe", new_bin);
    let mut corrupt = new_bin.to_vec();
    corrupt[3] ^= 0xFF;
    assert!(matches!(
        stage_verified_artifact(&staging, &target, &corrupt, &asset),
        Err(UpdateError::HashMismatch { .. })
    ));
    assert_eq!(fs::read(&target).unwrap(), old_bin);
    assert!(!backup_path_for(&target).exists());

    // Valid payload atomically backs up `.prev` and installs new binary.
    let prev_path = stage_verified_artifact(&staging, &target, new_bin, &asset)
        .unwrap()
        .expect("expected .prev backup path");
    assert_eq!(prev_path, backup_path_for(&target));
    assert_eq!(fs::read(&target).unwrap(), new_bin);
    assert_eq!(fs::read(&prev_path).unwrap(), old_bin);

    // Health check fails -> automatic rollback restores original binary.
    let outcome = rollback_if_unhealthy(&target, |_| false).unwrap();
    assert_eq!(outcome, RollbackOutcome::RolledBack(target.clone()));
    assert_eq!(fs::read(&target).unwrap(), old_bin);
    assert!(!prev_path.exists());

    // Rollback without `.prev` returns NoBackupAvailable.
    assert_eq!(rollback_previous(&target), Err(UpdateError::NoBackupAvailable));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn self_update_plan_enforces_pq_manifest_pe_cert_and_atomic_swap() {
    let root = temp_test_dir("self_upd_plan");
    let staging = root.join("staging");
    let target = root.join("new_hpw.exe");
    fs::write(&target, b"old-app-v1.0.0").unwrap();

    let sk = HybridSigningKey::from_seed(&[0x55; 32]);
    let vk = sk.verifying_key();

    let unsigned_pe = synthetic_pe64(false);
    let signed_pe = synthetic_pe64(true);
    assert!(!inspect_pe_authenticode(&unsigned_pe).has_certificate());
    assert!(inspect_pe_authenticode(&signed_pe).has_certificate());

    let m_u = make_manifest(SemVer(1, 1, 0), SemVer(1, 0, 0), make_asset("new_hpw.exe", &unsigned_pe));
    let (bytes_u, sig_u) = sign_manifest(&m_u, &sk).unwrap();
    assert!(matches!(
        UpdatePlan::prepare(
            &bytes_u,
            &sig_u,
            &vk,
            SemVer(1, 0, 0),
            "new_hpw.exe",
            &unsigned_pe,
            target.clone(),
            &staging,
            AuthenticodePolicy::RequirePeCertificate,
        ),
        Err(UpdateError::AuthenticodeFailed(_))
    ));

    let m_s = make_manifest(SemVer(1, 2, 0), SemVer(1, 0, 0), make_asset("new_hpw.exe", &signed_pe));
    let (bytes_s, sig_s) = sign_manifest(&m_s, &sk).unwrap();
    let plan = UpdatePlan::prepare(
        &bytes_s,
        &sig_s,
        &vk,
        SemVer(1, 0, 0),
        "new_hpw.exe",
        &signed_pe,
        target.clone(),
        &staging,
        AuthenticodePolicy::RequirePeCertificate,
    )
    .unwrap();
    assert!(plan.pe_has_certificate);
    assert!(plan.steps.iter().any(|s| matches!(s, UpdateStep::AtomicReplace { .. })));

    let backup = plan.execute(&staging, &signed_pe).unwrap().unwrap();
    assert_eq!(fs::read(&target).unwrap(), signed_pe);
    assert_eq!(fs::read(&backup).unwrap(), b"old-app-v1.0.0");

    assert_eq!(rollback_if_unhealthy(&target, |_| true).unwrap(), RollbackOutcome::Healthy);
    cleanup_backup(&target);
    assert!(!backup.exists());

    let _ = fs::remove_dir_all(&root);
}
