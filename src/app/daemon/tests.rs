//! Unit tests for `DaemonController`, dry-run OS guards, and authenticated IPC service.

use std::thread;

use super::controller::DaemonController;
use super::service::DaemonService;
use crate::app::ui::dashboard::ConnectionPhase;
use crate::ipc::commands::{CommandHandler, IpcCommand, IpcResponse};
use crate::ipc::pipe::IpcClient;
use crate::ipc::wire::auth::IpcAuthToken;

fn temp_daemon_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "newhpw_daemon_test_{}_{}",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn controller_handles_lifecycle_and_dry_run_guards() {
    let dir = temp_daemon_dir("lifecycle");
    let mut ctrl = DaemonController::open(&dir, true).expect("open daemon");

    assert_eq!(ctrl.handle(IpcCommand::Ping), IpcResponse::Pong);
    let uri = "vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?security=reality#Frankfurt";
    let prof = ctrl.import_uri(uri).expect("import vless uri");
    assert_eq!(prof.host, "vpn.example.com");

    match ctrl.handle(IpcCommand::Connect { profile_id: prof.id.clone(), tun_mode: true }) {
        IpcResponse::Ok { message } => assert!(message.contains("Connected")),
        other => panic!("unexpected response: {other:?}"),
    }
    assert_eq!(ctrl.dashboard_snapshot().phase, ConnectionPhase::Connected);

    match ctrl.handle(IpcCommand::SetKillSwitch { enabled: true }) {
        IpcResponse::Ok { .. } => assert!(ctrl.dashboard_snapshot().kill_switch_armed),
        other => panic!("kill switch failed: {other:?}"),
    }
    match ctrl.handle(IpcCommand::SetSystemProxy { host_port: Some("127.0.0.1:10809".into()) }) {
        IpcResponse::Ok { .. } => assert!(ctrl.dashboard_snapshot().system_proxy_active),
        other => panic!("proxy failed: {other:?}"),
    }
    match ctrl.handle(IpcCommand::Shutdown) {
        IpcResponse::Ok { .. } => assert!(ctrl.is_shutdown_requested()),
        other => panic!("shutdown failed: {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn daemon_service_authenticated_memory_ipc_roundtrip() {
    let dir = temp_daemon_dir("ipc");
    let ctrl = DaemonController::open(&dir, true).expect("open daemon");
    let token = IpcAuthToken::new([0x5A; 32]);
    let mut svc = DaemonService::with_token(ctrl, "unit-test", token.clone());

    let (mut srv_end, cli_end) = DaemonService::memory_pair();
    let handle = thread::spawn(move || {
        svc.serve_stream(&mut srv_end).expect("serve stream");
        svc.controller().is_shutdown_requested()
    });

    let mut client = IpcClient::connect_memory(cli_end, token);
    assert_eq!(client.call(&IpcCommand::Ping).unwrap(), IpcResponse::Pong);
    assert!(matches!(
        client.call(&IpcCommand::Connect { profile_id: "node-1".into(), tun_mode: false }).unwrap(),
        IpcResponse::Ok { .. }
    ));
    match client.call(&IpcCommand::Status).unwrap() {
        IpcResponse::Status { connected, active_profile, .. } => {
            assert!(connected);
            assert_eq!(active_profile.as_deref(), Some("node-1"));
        }
        other => panic!("expected status, got {other:?}"),
    }
    assert!(matches!(client.call(&IpcCommand::Shutdown).unwrap(), IpcResponse::Ok { .. }));
    assert!(handle.join().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}
