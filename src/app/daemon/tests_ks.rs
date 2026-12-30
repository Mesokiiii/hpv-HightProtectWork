//! Unit tests for `DaemonKillSwitch` state machine, WAL settings sync, and Crash Lockdown.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use super::controller::DaemonController;
use super::kill_switch::{DaemonKillSwitch, KillSwitchMode};
use crate::ipc::commands::{CommandHandler, IpcCommand, IpcResponse};
use crate::storage::store::AppSettingsV2;
use crate::storage::{AppSettings, ProfileStore};

const TEST_URI: &str = "vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?security=reality&sni=example.com&pbk=1111111111111111111111111111111111111111111#KSNode";

fn temp_ks_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("newhpw_ks_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn daemon_kill_switch_state_transitions() {
    let mut ks = DaemonKillSwitch::new(false, true);
    assert_eq!(ks.mode(), KillSwitchMode::Off);
    assert!(!ks.is_desired() && !ks.is_armed() && !ks.is_lockdown());

    ks.set_desired(true);
    assert_eq!(ks.mode(), KillSwitchMode::Standby);
    assert!(ks.is_desired() && !ks.is_armed() && !ks.is_lockdown());

    assert!(ks.arm_live(42, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))], false, Vec::new()).expect("arm_live") > 0);
    assert_eq!(ks.mode(), KillSwitchMode::Armed);
    assert!(ks.is_armed() && !ks.is_lockdown());

    assert!(ks.arm_lockdown().expect("arm_lockdown") > 0);
    assert_eq!(ks.mode(), KillSwitchMode::Lockdown);
    assert!(ks.is_armed() && ks.is_lockdown());

    ks.disarm_to_standby().expect("disarm_to_standby");
    assert_eq!(ks.mode(), KillSwitchMode::Standby);
    assert!(ks.is_desired() && !ks.is_armed() && !ks.is_lockdown());

    ks.arm_lockdown().expect("re-arm lockdown");
    ks.disarm_off().expect("disarm_off");
    assert_eq!(ks.mode(), KillSwitchMode::Off);
    assert!(!ks.is_desired() && !ks.is_armed() && !ks.is_lockdown());
}

#[test]
fn controller_initializes_desired_from_persisted_settings() {
    let dir = temp_ks_dir("init_desired");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let mut store = ProfileStore::open(dir.join("profiles.wal")).expect("open wal");
    let mut s = AppSettings::default();
    s.kill_switch = true;
    store.save_settings(s).expect("save settings");
    drop(store);

    let mut ctrl = DaemonController::open(&dir, true).expect("open daemon");
    match ctrl.handle(IpcCommand::Status) {
        IpcResponse::Status { kill_switch, kill_switch_desired, kill_switch_lockdown, .. } => {
            assert!(!kill_switch && kill_switch_desired && !kill_switch_lockdown);
        }
        other => panic!("unexpected status: {other:?}"),
    }
    drop(ctrl);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_kill_switch_persists_without_clobbering_ui_settings() {
    let dir = temp_ks_dir("wal_sync");
    let mut ctrl = DaemonController::open(&dir, true).expect("open daemon");
    {
        let mut ui = ProfileStore::open(dir.join("profiles.wal")).expect("open ui wal");
        let mut s = ui.settings().clone();
        (s.dpi_bypass, s.http_port) = (false, 18089);
        ui.save_settings(s).expect("save v1");
        let mut v2 = AppSettingsV2::default();
        (v2.allow_lan, v2.mtu) = (true, 1420);
        ui.save_settings_v2(v2).expect("save v2");
    }
    assert!(matches!(ctrl.handle(IpcCommand::SetKillSwitch { enabled: true }), IpcResponse::Ok { .. }));
    let reloaded = ProfileStore::open(dir.join("profiles.wal")).expect("reopen wal");
    assert!(reloaded.settings().kill_switch && !reloaded.settings().dpi_bypass && reloaded.settings().http_port == 18089);
    let v2 = reloaded.settings_v2().expect("settings_v2 must survive");
    assert!(v2.allow_lan && v2.mtu == 1420);
    drop(ctrl);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn crash_lockdown_survives_failed_reconnect_and_clears_on_disconnect() {
    let dir = temp_ks_dir("lockdown");
    let mut ctrl = DaemonController::open(&dir, true).expect("open daemon");
    let prof = ctrl.import_uri(TEST_URI).expect("import");
    assert!(matches!(ctrl.handle(IpcCommand::Connect { profile_id: prof.id.clone(), tun_mode: true }), IpcResponse::Ok { .. }));
    assert!(matches!(ctrl.handle(IpcCommand::SetKillSwitch { enabled: true }), IpcResponse::Ok { .. }));

    ctrl.enter_crash_lockdown().expect("enter crash lockdown");
    match ctrl.handle(IpcCommand::Status) {
        IpcResponse::Status { connected, active_profile, tun_mode, kill_switch, kill_switch_desired, kill_switch_lockdown, .. } => {
            assert!(!connected && !tun_mode && active_profile.as_deref() == Some(prof.id.as_str()));
            assert!(kill_switch && kill_switch_desired && kill_switch_lockdown);
        }
        other => panic!("unexpected status: {other:?}"),
    }

    // Missing-profile & stage/config failures during reconnect must preserve Lockdown.
    assert!(matches!(ctrl.handle(IpcCommand::Connect { profile_id: "missing-id".into(), tun_mode: true }), IpcResponse::Error { code: 404, .. }));
    assert!(ctrl.ks.is_armed() && ctrl.ks.is_lockdown());
    let blocker = dir.join("not_a_dir");
    std::fs::write(&blocker, b"x").expect("write file");
    ctrl.data_dir = Some(blocker);
    assert!(matches!(ctrl.handle(IpcCommand::Connect { profile_id: prof.id.clone(), tun_mode: true }), IpcResponse::Error { code: 500, .. }));
    assert!(ctrl.ks.is_armed() && ctrl.ks.is_lockdown());

    // Explicit Disconnect always clears Lockdown and disarms WFP, preserving desired policy.
    ctrl.data_dir = Some(dir.clone());
    assert!(matches!(ctrl.handle(IpcCommand::Disconnect), IpcResponse::Ok { .. }));
    match ctrl.handle(IpcCommand::Status) {
        IpcResponse::Status { connected, active_profile, kill_switch, kill_switch_desired, kill_switch_lockdown, .. } => {
            assert!(!connected && active_profile.is_none() && !kill_switch && !kill_switch_lockdown && kill_switch_desired);
        }
        other => panic!("unexpected status: {other:?}"),
    }
    drop(ctrl);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_kill_switch_false_clears_lockdown_and_desired() {
    let dir = temp_ks_dir("clear_lockdown");
    let mut ctrl = DaemonController::open(&dir, true).expect("open daemon");
    let prof = ctrl.import_uri(TEST_URI).expect("import");
    assert!(matches!(ctrl.handle(IpcCommand::Connect { profile_id: prof.id, tun_mode: true }), IpcResponse::Ok { .. }));
    assert!(matches!(ctrl.handle(IpcCommand::SetKillSwitch { enabled: true }), IpcResponse::Ok { .. }));
    ctrl.enter_crash_lockdown().expect("enter crash lockdown");
    assert!(ctrl.ks.is_lockdown());
    assert!(matches!(ctrl.handle(IpcCommand::SetKillSwitch { enabled: false }), IpcResponse::Ok { .. }));
    assert!(!ctrl.ks.is_armed() && !ctrl.ks.is_lockdown() && !ctrl.ks.is_desired());
    drop(ctrl);
    let _ = std::fs::remove_dir_all(&dir);
}
