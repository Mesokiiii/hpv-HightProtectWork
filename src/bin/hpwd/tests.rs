//! Unit tests for `hpwd.exe` CLI argument parsing and working-set trimming integration.

use std::path::PathBuf;

use new_hpw::os::win32::memory::working_set::trim_working_set;

use crate::args::{help_text, parse_args, version_text, HpwdAction};

#[test]
fn test_parse_defaults() {
    let act = parse_args(Vec::<&str>::new()).expect("empty args must produce default Run config");
    match act {
        HpwdAction::Run(cfg) => {
            assert!(cfg.session_id.starts_with("daemon-"));
            assert!(!cfg.data_dir.as_os_str().is_empty());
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
    assert!(help_text().contains("--dry-run"));
    assert!(version_text().contains("hpwd "));
    assert!(version_text().contains("zero-GUI"));
}

#[test]
fn test_parse_full_options_and_equals_form() {
    let act = parse_args([
        "--session",
        "svc_01",
        "--data-dir",
        r"C:\Temp\hpw_data",
        "--dry-run",
        "--below-normal",
    ])
    .expect("valid flags must parse");

    match act {
        HpwdAction::Run(cfg) => {
            assert_eq!(cfg.session_id, "svc_01");
            assert_eq!(cfg.data_dir, PathBuf::from(r"C:\Temp\hpw_data"));
            assert!(cfg.dry_run);
            assert!(cfg.below_normal);
        }
        other => panic!("expected Run, got {other:?}"),
    }

    let inline = parse_args(["--session=alpha-2", "--data-dir=D:\\hpw"])
        .expect("inline = form must parse");
    match inline {
        HpwdAction::Run(cfg) => {
            assert_eq!(cfg.session_id, "alpha-2");
            assert_eq!(cfg.data_dir, PathBuf::from(r"D:\hpw"));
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
    assert!(parse_args(["--unknown-flag"]).is_err());
}

#[test]
fn test_hpwd_trim_working_set_callable() {
    assert!(trim_working_set(), "trim_working_set must succeed from hpwd binary");
}
