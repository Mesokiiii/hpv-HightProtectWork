//! Unit tests for `hpw-tray` argument parsing, sibling UI resolution, and RAM trimming.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use new_hpw::ipc::commands::IpcResponse;
use new_hpw::os::win32::memory::working_set::trim_working_set;

use crate::args::{help_text, parse_args, version_text, TrayAction, TrayMode, DEFAULT_SESSION_ID};
use crate::ipc_bridge::{format_status_summary, resolve_key_dir};
use crate::spawn_ui::{resolve_ui_binary_in_dir, UI_BIN_NAME};

#[cfg(windows)]
use crate::spawn_ui::FALLBACK_GUI_BIN_NAME;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_temp_dir(tag: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("hpw_tray_test_{}_{}_{}", tag, std::process::id(), seq));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn test_parse_defaults() {
    let act = parse_args(Vec::<&str>::new()).expect("empty args must produce default Daemon config");
    match act {
        TrayAction::Run(cfg) => {
            assert_eq!(cfg.session_id, DEFAULT_SESSION_ID);
            assert_eq!(cfg.key_dir, None);
            assert!(!cfg.dry_run);
            assert_eq!(cfg.mode, TrayMode::Daemon);
            assert!(!resolve_key_dir(&cfg).as_os_str().is_empty());
        }
        other => panic!("expected Run, got {other:?}"),
    }
}

#[test]
fn test_parse_help_version_and_flags() {
    assert_eq!(parse_args(["--help"]).unwrap(), TrayAction::Help);
    assert_eq!(parse_args(["-h"]).unwrap(), TrayAction::Help);
    assert_eq!(parse_args(["--version"]).unwrap(), TrayAction::Version);
    assert_eq!(parse_args(["-V"]).unwrap(), TrayAction::Version);
    assert!(help_text().contains("--session"));
    assert!(help_text().contains("--key-dir"));
    assert!(help_text().contains("--dry-run"));
    assert!(version_text().contains("hpw-tray "));

    let act = parse_args(["--session", "custom_01", "--key-dir", "keys_dir", "--dry-run", "--net-heal"])
        .expect("valid flags must parse");
    match act {
        TrayAction::Run(cfg) => {
            assert_eq!(cfg.session_id, "custom_01");
            assert_eq!(cfg.key_dir, Some(PathBuf::from("keys_dir")));
            assert!(cfg.dry_run);
            assert_eq!(cfg.mode, TrayMode::NetHeal);
        }
        other => panic!("expected Run, got {other:?}"),
    }

    let open = parse_args(["--session=s2", "--open-ui", "--deep-link=newhpw://connect"])
        .expect("inline open-ui with deep-link must parse");
    match open {
        TrayAction::Run(cfg) => {
            assert_eq!(cfg.session_id, "s2");
            assert_eq!(cfg.mode, TrayMode::OpenUi { deep_link: Some("newhpw://connect".into()) });
        }
        other => panic!("expected Run, got {other:?}"),
    }
}

#[test]
fn test_parse_rejects_invalid_and_conflicting_args() {
    assert!(parse_args(["--session", "../escape"]).is_err());
    assert!(parse_args(["--session", ""]).is_err());
    assert!(parse_args(["--session"]).is_err());
    assert!(parse_args(["--key-dir"]).is_err());
    assert!(parse_args(["--key-dir="]).is_err());
    assert!(parse_args(["--toggle", "--net-heal"]).is_err());
    assert!(parse_args(["--toggle", "--deep-link", "newhpw://x"]).is_err());
    assert!(parse_args(["--open-ui", "--deep-link", "-evil"]).is_err());
    assert!(parse_args(["--unknown-flag"]).is_err());
}

#[test]
fn test_resolve_sibling_ui_binary_exact_and_missing() {
    let dir = make_temp_dir("sibling_ui");
    assert!(resolve_ui_binary_in_dir(&dir).is_err(), "empty dir must fail without PATH fallback");

    let ui_file = dir.join(UI_BIN_NAME);
    fs::write(&ui_file, b"stub").expect("write stub hpw-ui");
    let resolved = resolve_ui_binary_in_dir(&dir).expect("must resolve exact sibling UI binary");
    assert!(!resolved.is_fallback_gui);
    assert_eq!(resolved.exe_path.file_name().and_then(|s| s.to_str()), Some(UI_BIN_NAME));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn test_resolve_sibling_ui_windows_fallback_to_new_hpw() {
    let dir = make_temp_dir("win_fallback");
    let fallback = dir.join(FALLBACK_GUI_BIN_NAME);
    fs::write(&fallback, b"stub").expect("write stub new_hpw.exe");

    let resolved = resolve_ui_binary_in_dir(&dir).expect("must fall back to sibling new_hpw.exe");
    assert!(resolved.is_fallback_gui);
    assert_eq!(
        resolved.exe_path.file_name().and_then(|s| s.to_str()),
        Some(FALLBACK_GUI_BIN_NAME)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_status_formatting_and_trim_working_set() {
    let armed = IpcResponse::Status {
        connected: true, active_profile: Some("pq-eu-1".into()), tun_mode: true,
        kill_switch: true, kill_switch_desired: true, kill_switch_lockdown: false,
        system_proxy: None,
    };
    let line = format_status_summary(&armed);
    assert!(line.contains("Connected") && line.contains("pq-eu-1") && line.contains("KS:ON"));

    let wait = IpcResponse::Status {
        connected: true, active_profile: Some("pq-eu-1".into()), tun_mode: false,
        kill_switch: false, kill_switch_desired: true, kill_switch_lockdown: false,
        system_proxy: Some("127.0.0.1:10809".into()),
    };
    assert!(format_status_summary(&wait).contains("KS:WAIT"));

    let lockdown = IpcResponse::Status {
        connected: false, active_profile: Some("pq-eu-1".into()), tun_mode: true,
        kill_switch: true, kill_switch_desired: true, kill_switch_lockdown: true,
        system_proxy: None,
    };
    assert!(format_status_summary(&lockdown).contains("LOCKDOWN"));

    assert!(trim_working_set(), "trim_working_set must be callable and succeed from hpw-tray");
}
