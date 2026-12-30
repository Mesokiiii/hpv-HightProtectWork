//! End-to-end IPC command round-trip, Status wire-compat, MIC SDDL, and auth gate tests.

use std::thread;

use crate::ipc::commands::dispatch::{AuthenticatedDispatcher, CommandHandler};
use crate::ipc::commands::schema::{IpcCommand, IpcResponse, StatsSnapshot};
use crate::ipc::pipe::{IpcClient, MemoryPipeChannel};
use crate::ipc::wire::auth::{seal_ipc_frame, IpcAuthToken};
use crate::ipc::IpcError;

struct MockDaemon {
    connected: bool,
    profile: Option<String>,
    tun_mode: bool,
    kill_switch: bool,
    kill_switch_desired: bool,
    kill_switch_lockdown: bool,
    proxy: Option<String>,
    reloads: u32,
}

impl MockDaemon {
    fn new() -> Self {
        Self {
            connected: false, profile: None, tun_mode: false, kill_switch: false,
            kill_switch_desired: false, kill_switch_lockdown: false, proxy: None, reloads: 0,
        }
    }
}

impl CommandHandler for MockDaemon {
    fn handle(&mut self, cmd: IpcCommand) -> IpcResponse {
        match cmd {
            IpcCommand::Ping => IpcResponse::Pong,
            IpcCommand::Status => IpcResponse::Status {
                connected: self.connected, active_profile: self.profile.clone(),
                tun_mode: self.tun_mode, kill_switch: self.kill_switch,
                kill_switch_desired: self.kill_switch_desired,
                kill_switch_lockdown: self.kill_switch_lockdown, system_proxy: self.proxy.clone(),
            },
            IpcCommand::Connect { profile_id, tun_mode } => {
                self.connected = true; self.profile = Some(profile_id); self.tun_mode = tun_mode;
                IpcResponse::Ok { message: "connected".into() }
            }
            IpcCommand::Disconnect => {
                self.connected = false; self.profile = None; self.kill_switch_lockdown = false;
                IpcResponse::Ok { message: "disconnected".into() }
            }
            IpcCommand::SetKillSwitch { enabled } => {
                self.kill_switch = enabled; self.kill_switch_desired = enabled;
                IpcResponse::Ok { message: "kill_switch_updated".into() }
            }
            IpcCommand::SetSystemProxy { host_port } => {
                self.proxy = host_port; IpcResponse::Ok { message: "proxy_updated".into() }
            }
            IpcCommand::GetStats => IpcResponse::Stats(StatsSnapshot {
                bytes_tx: 4096, bytes_rx: 8192, active_connections: 3, uptime_secs: 120,
            }),
            IpcCommand::ReloadRoutes => {
                self.reloads += 1; IpcResponse::Ok { message: format!("reloaded:{}", self.reloads) }
            }
            IpcCommand::Shutdown => IpcResponse::Ok { message: "bye".into() },
            _ => IpcResponse::Error { code: 501, message: "unimplemented".into() },
        }
    }
}

#[test]
fn memory_pipe_command_roundtrip_all_variants() {
    let token = IpcAuthToken([0x55u8; 32]);
    let (client_end, mut server_end) = MemoryPipeChannel::pair();
    let mut disp = AuthenticatedDispatcher::new(token.clone());
    let srv = thread::spawn(move || {
        disp.serve_loop(&mut server_end, &mut MockDaemon::new()).unwrap();
    });

    let mut cli = IpcClient::connect_memory(client_end, token);
    assert_eq!(cli.call(&IpcCommand::Ping).unwrap(), IpcResponse::Pong);
    assert_eq!(
        cli.call(&IpcCommand::Connect { profile_id: "pq-tokyo-01".into(), tun_mode: true }).unwrap(),
        IpcResponse::Ok { message: "connected".into() }
    );
    assert_eq!(
        cli.call(&IpcCommand::SetKillSwitch { enabled: true }).unwrap(),
        IpcResponse::Ok { message: "kill_switch_updated".into() }
    );
    assert_eq!(
        cli.call(&IpcCommand::SetSystemProxy { host_port: Some("127.0.0.1:10808".into()) }).unwrap(),
        IpcResponse::Ok { message: "proxy_updated".into() }
    );
    assert_eq!(
        cli.call(&IpcCommand::Status).unwrap(),
        IpcResponse::Status {
            connected: true, active_profile: Some("pq-tokyo-01".into()), tun_mode: true,
            kill_switch: true, kill_switch_desired: true, kill_switch_lockdown: false,
            system_proxy: Some("127.0.0.1:10808".into()),
        }
    );
    assert_eq!(
        cli.call(&IpcCommand::GetStats).unwrap(),
        IpcResponse::Stats(StatsSnapshot { bytes_tx: 4096, bytes_rx: 8192, active_connections: 3, uptime_secs: 120 })
    );
    assert_eq!(cli.call(&IpcCommand::ReloadRoutes).unwrap(), IpcResponse::Ok { message: "reloaded:1".into() });
    assert_eq!(cli.call(&IpcCommand::Disconnect).unwrap(), IpcResponse::Ok { message: "disconnected".into() });
    assert_eq!(cli.call(&IpcCommand::Shutdown).unwrap(), IpcResponse::Ok { message: "bye".into() });
    srv.join().unwrap();
}

#[test]
fn dispatcher_rejects_forged_and_replayed_frames_before_json_parse() {
    let token = IpcAuthToken([0x99u8; 32]);
    let mut disp = AuthenticatedDispatcher::new(token.clone());
    let mut daemon = MockDaemon::new();
    let mut bad = seal_ipc_frame(token.as_bytes(), 1, b"{{{{invalid-json").unwrap();
    bad[10] ^= 0x5A;
    assert_eq!(disp.dispatch_frame(&bad, &mut daemon), Err(IpcError::AuthFailed));

    let good = seal_ipc_frame(token.as_bytes(), 1, &IpcCommand::Ping.to_json_bytes()).unwrap();
    assert_eq!(disp.dispatch_frame(&good, &mut daemon).unwrap().0, IpcCommand::Ping);
    assert_eq!(disp.dispatch_frame(&good, &mut daemon), Err(IpcError::ReplayDetected { seq: 1, min_expected: 2 }));
}

#[test]
fn status_json_backward_compat_and_lockdown_roundtrip() {
    let legacy = br#"{"resp":"status","connected":true,"active_profile":"p1","tun_mode":true,"kill_switch":true,"system_proxy":null}"#;
    assert_eq!(
        IpcResponse::from_json_bytes(legacy).unwrap(),
        IpcResponse::Status {
            connected: true, active_profile: Some("p1".into()), tun_mode: true,
            kill_switch: true, kill_switch_desired: true, kill_switch_lockdown: false, system_proxy: None,
        }
    );
    let lockdown = IpcResponse::Status {
        connected: false, active_profile: Some("p1".into()), tun_mode: true,
        kill_switch: true, kill_switch_desired: true, kill_switch_lockdown: true, system_proxy: None,
    };
    assert_eq!(IpcResponse::from_json_bytes(&lockdown.to_json_bytes()).unwrap(), lockdown);
}

#[cfg(windows)]
#[test]
fn per_session_sddl_includes_medium_mic_and_builds_sd() {
    use crate::ipc::pipe::win_acl::{build_per_session_sddl, build_pipe_security_descriptor};
    let sddl = build_per_session_sddl().expect("build_per_session_sddl must succeed");
    assert!(sddl.ends_with("S:(ML;;NWNR;;;ME)"), "missing Medium NWNR MIC SACL: {sddl}");
    assert!(build_pipe_security_descriptor().is_ok(), "SD conversion must succeed");
}
