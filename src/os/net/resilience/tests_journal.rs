//! Extra offline unit tests for journal length bounds and corrupt-journal backup behavior.

use std::fs;
use std::path::PathBuf;

use super::{heal_network_state, journal_io, journal_path, NetStateJournal};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("new_hpw_jtest_{}_{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn try_encode_rejects_oversized_fields_without_truncation() {
    let j = NetStateJournal {
        orig_proxy_bypass: "x".repeat(5000),
        ..NetStateJournal::default()
    };
    assert!(j.try_encode().is_err());
}

#[test]
fn corrupt_journal_under_force_dry_run_skips_proxy_reset_and_backups() {
    let dir = temp_dir("corrupt");
    fs::write(journal_path(&dir), b"BAD!corrupt").expect("write corrupt journal");
    let rep = heal_network_state(&dir, true, true).expect("dry-run corrupt heal");
    assert!(rep.journal_found && !rep.proxy_restored && !rep.journal_cleared);
    assert!(rep.actions.iter().any(|a| a.contains("back up corrupt journal")));
    assert!(rep.actions.iter().any(|a| a.contains("skipped resetting proxy")));

    let backup = journal_io::backup_corrupt_journal(&dir).expect("backup corrupt journal");
    assert_eq!(fs::read(&backup).expect("read backup"), b"BAD!corrupt");
    let _ = fs::remove_dir_all(&dir);
}
