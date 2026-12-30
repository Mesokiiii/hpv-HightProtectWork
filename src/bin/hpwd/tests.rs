//! Unit tests for `hpwd.exe` CLI argument parsing, watchdog lifecycle, and working-set trimming.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use new_hpw::app::daemon::controller::DaemonController;
use new_hpw::app::daemon::service::DaemonService;
use new_hpw::ipc::wire::IpcAuthToken;
use new_hpw::os::win32::memory::working_set::trim_working_set;

use crate::args::{help_text, parse_args, version_text, HpwdAction};
use crate::watchdog::WatchdogGuard;

#[test]
fn test_parse_defaults() {
    let act = parse_args(Vec::<&str>::new()).expect("empty args must produce default Run config");
    match act {
        HpwdAction::Run(cfg) => {
            assert!(cfg.session_id.starts_with("daemon-"));
            assert!(!cfg.data_dir.as_os_str().is_empty());
            assert!(!cfg.key_dir.as_os_str().is_empty());
            assert!(!cfg.dry_run);
            assert!(!cfg.below_normal);
        }
        other => panic!("expected Run, got {other:?}"),
    }
}

#[test]
fn test_parse_help_and_version() {
    assert_eq!(parse_args(["--help"]).unwrap(), HpwdAction::Help);
    assert_eq!(parse_args(["-h"]).unwrap(), HpwdAction::Help);
    assert_eq!(parse_args(["--version"]).unwrap(), HpwdAction::Version);
    assert_eq!(parse_args(["-V"]).unwrap(), HpwdAction::Version);
    assert!(help_text().contains("--session"));
    assert!(help_text().contains("--data-dir"));
    assert!(help_text().contains("--key-dir"));
    assert!(help_text().contains("--dry-run"));
    assert!(version_text().contains("hpwd "));
    assert!(version_text().contains("zero-GUI"));
}

#[test]
fn test_parse_full_options_and_equals_form() {
    let act = parse_args([
        "--session", "svc_01",
        "--data-dir", r"C:\Temp\hpw_data",
        "--key-dir", r"C:\Temp\hpw_run",
        "--dry-run",
        "--below-normal",
    ])
    .expect("valid flags must parse");

    match act {
        HpwdAction::Run(cfg) => {
            assert_eq!(cfg.session_id, "svc_01");
            assert_eq!(cfg.data_dir, PathBuf::from(r"C:\Temp\hpw_data"));
            assert_eq!(cfg.key_dir, PathBuf::from(r"C:\Temp\hpw_run"));
            assert!(cfg.dry_run);
            assert!(cfg.below_normal);
        }
        other => panic!("expected Run, got {other:?}"),
    }

    let inline = parse_args(["--session=alpha-2", "--data-dir=D:\\hpw", "--key-dir=D:\\run"])
        .expect("inline = form must parse");
    match inline {
        HpwdAction::Run(cfg) => {
            assert_eq!(cfg.session_id, "alpha-2");
            assert_eq!(cfg.data_dir, PathBuf::from(r"D:\hpw"));
            assert_eq!(cfg.key_dir, PathBuf::from(r"D:\run"));
            assert!(!cfg.dry_run);
        }
        other => panic!("expected Run, got {other:?}"),
    }
}

#[test]
fn test_parse_rejects_invalid_session_and_missing_values() {
    assert!(parse_args(["--session", "../escape"]).is_err());
    assert!(parse_args(["--session", ""]).is_err());
    assert!(parse_args(["--session"]).is_err());
    assert!(parse_args(["--data-dir"]).is_err());
    assert!(parse_args(["--data-dir="]).is_err());
    assert!(parse_args(["--key-dir"]).is_err());
    assert!(parse_args(["--key-dir="]).is_err());
    assert!(parse_args(["--data-dir", "bad\0dir"]).is_err());
    assert!(parse_args(["--key-dir", "bad\0key"]).is_err());
    assert!(parse_args(["--unknown-flag"]).is_err());
}

#[test]
fn test_watchdog_spawns_and_stops_cleanly() {
    let dir = std::env::temp_dir().join(format!("newhpw_wd_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ctrl = DaemonController::open(&dir, true).expect("open dry-run");
    let svc = Arc::new(Mutex::new(DaemonService::with_token(ctrl, "wd-test", IpcAuthToken::new([7u8; 32]))));
    let guard = WatchdogGuard::spawn(Arc::clone(&svc));
    std::thread::sleep(std::time::Duration::from_millis(60));
    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_hpwd_trim_working_set_callable() {
    assert!(trim_working_set(), "trim_working_set must succeed from hpwd binary");
}
