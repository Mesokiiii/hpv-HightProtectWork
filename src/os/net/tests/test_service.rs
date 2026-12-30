//! Dry-run unit tests for SCM ServiceController, LUA AutoStart, and RAII guard drops.
//!
//! Strictly guaranteed NOT to mutate host SCM services, registry keys, or proxy settings.

use crate::os::net::proxy::{ProxyGuard, ProxySnapshot};
use crate::os::net::service::{
    AutoStart, AutoStartPlan, ServiceControl, ServiceController, ServiceState,
};
use crate::os::net::wfp::{KillSwitch, KillSwitchConfig};
use crate::os::net::OsNetError;

#[test]
fn service_state_transitions_and_control_signals() {
    let ctrl = ServiceController::new("new_hpw_svc").expect("valid service name");
    assert_eq!(ctrl.state(), ServiceState::Stopped);
    assert!(!ctrl.is_stop_requested());

    // Illegal jump Stopped -> Running must fail.
    assert!(matches!(ctrl.report_running(), Err(OsNetError::InvalidState(_))));

    ctrl.report_starting(3_000).expect("Stopped -> Starting");
    assert_eq!(ctrl.state(), ServiceState::Starting);
    ctrl.report_running().expect("Starting -> Running");
    assert_eq!(ctrl.state(), ServiceState::Running);

    let status = ctrl.build_status(ServiceState::Running, 0, 0);
    assert_eq!(status.dwCurrentState, ServiceState::Running.to_win32_state());
    assert_ne!(status.dwControlsAccepted, 0);

    assert_eq!(ctrl.handle_control(ServiceControl::Interrogate), 0);
    assert!(!ctrl.is_stop_requested());
    assert_eq!(ctrl.handle_control(ServiceControl::Stop), 0);
    assert!(ctrl.is_stop_requested());
    assert_ne!(ctrl.handle_control(ServiceControl::Unknown(0xEE)), 0);

    ctrl.report_stopping(2_000).expect("Running -> Stopping");
    ctrl.report_stopped(0).expect("Stopping -> Stopped");
    assert_eq!(ctrl.state(), ServiceState::Stopped);
}

#[test]
fn autostart_dry_run_quoting_and_injection_defense() {
    assert!(AutoStartPlan::build("hpw", "C:\\bad\"path\\hpw.exe", &[]).is_err());
    assert!(AutoStartPlan::build("hpw", "relative\\hpw.exe", &[]).is_err());
    assert!(AutoStartPlan::build("hpw", "C:\\hpw.exe", &["--bad\narg"]).is_err());
    let bs = AutoStartPlan::build("hpw", "C:\\hpw.exe", &["C:\\dir with space\\"]).unwrap();
    assert_eq!(bs.command_line, "\"C:\\hpw.exe\" \"C:\\dir with space\\\\\"");
    let tab = AutoStartPlan::build("hpw", "C:\\hpw.exe", &["a\tb"]).unwrap();
    assert_eq!(tab.command_line, "\"C:\\hpw.exe\" \"a\tb\"");

    let mut auto = AutoStart::new_dry_run("new_hpw").expect("valid app name");
    assert!(!auto.is_enabled().unwrap());
    let plan = auto
        .enable("C:\\Program Files\\new_hpw\\new_hpw.exe", &["--minimized", "--cfg", "my config.toml"])
        .expect("dry-run enable");
    assert_eq!(
        plan.command_line,
        "\"C:\\Program Files\\new_hpw\\new_hpw.exe\" --minimized --cfg \"my config.toml\""
    );
    assert!(auto.is_enabled().unwrap());
    assert_eq!(auto.query().unwrap().as_deref(), Some(plan.command_line.as_str()));
    assert!(auto.disable().unwrap());
    assert!(!auto.disable().unwrap());
}

#[test]
fn raii_drop_safety_in_dry_run() {
    {
        let mut ks = KillSwitch::new_dry_run();
        let cfg = KillSwitchConfig::new(0x10, Vec::new()).with_dry_run(true);
        assert_eq!(ks.arm(&cfg).unwrap(), 39);
        assert!(ks.is_armed());
    }
    {
        let mut guard = ProxyGuard::new_dry_run(ProxySnapshot::direct());
        guard.enable_http_proxy("127.0.0.1:10809", "localhost").unwrap();
        assert!(guard.is_active());
    }
}
