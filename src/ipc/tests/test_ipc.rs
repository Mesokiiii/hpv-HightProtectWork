//! End-to-end IPC command round-trip and pre-JSON auth gate tests.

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
    proxy: Option<String>,
    reloads: u32,
}

impl MockDaemon {
    fn new() -> Self {
        Self {
            connected: false,
            profile: None,
            tun_mode: false,
            kill_switch: false,
            proxy: None,
            reloads: 0,
        }
    }
}

impl CommandHandler for MockDaemon {
    fn handle(&mut self, cmd: IpcCommand) -> IpcResponse {
        match cmd {
            IpcCommand::Ping => IpcResponse::Pong,
            IpcCommand::Status => IpcResponse::Status {
                connected: self.connected,
                active_profile: self.profile.clone(),
                tun_mode: self.tun_mode,
                kill_switch: self.kill_switch,
                system_proxy: self.proxy.clone(),
            },
            IpcCommand::Connect { profile_id, tun_mode } => {
                self.connected = true;
                self.profile = Some(profile_id);
                self.tun_mode = tun_mode;
                IpcResponse::Ok { message: "connected".into() }
            }
            IpcCommand::Disconnect => {
                self.connected = false;
                self.profile = None;
                IpcResponse::Ok { message: "disconnected".into() }
            }
            IpcCommand::SetKillSwitch { enabled } => {
                self.kill_switch = enabled;
                IpcResponse::Ok { message: "kill_switch_updated".into() }
            }
            IpcCommand::SetSystemProxy { host_port } => {
                self.proxy = host_port;
                IpcResponse::Ok { message: "proxy_updated".into() }
            }
            IpcCommand::GetStats => IpcResponse::Stats(StatsSnapshot {
                bytes_tx: 4096,
                bytes_rx: 8192,
                active_connections: 3,
                uptime_secs: 120,
            }),
            IpcCommand::ReloadRoutes => {
                self.reloads += 1;
                IpcResponse::Ok { message: format!("reloaded:{}", self.reloads) }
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
        let mut daemon = MockDaemon::new();
        disp.serve_loop(&mut server_end, &mut daemon).unwrap();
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
            connected: true,
            active_profile: Some("pq-tokyo-01".into()),
            tun_mode: true,
            kill_switch: true,
            system_proxy: Some("127.0.0.1:10808".into()),
        }
    );
    assert_eq!(
        cli.call(&IpcCommand::GetStats).unwrap(),
        IpcResponse::Stats(StatsSnapshot {
            bytes_tx: 4096, bytes_rx: 8192, active_connections: 3, uptime_secs: 120,
        })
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

    // Forged MAC carrying invalid JSON MUST fail with AuthFailed (NOT JsonSyntax!).
    let mut bad = seal_ipc_frame(token.as_bytes(), 1, b"{{{{invalid-json").unwrap();
    bad[10] ^= 0x5A;
    assert_eq!(disp.dispatch_frame(&bad, &mut daemon), Err(IpcError::AuthFailed));

    // Valid frame succeeds, exact replay fails with ReplayDetected before JSON parse.
    let good = seal_ipc_frame(token.as_bytes(), 1, &IpcCommand::Ping.to_json_bytes()).unwrap();
    let (cmd, _) = disp.dispatch_frame(&good, &mut daemon).unwrap();
    assert_eq!(cmd, IpcCommand::Ping);
    assert_eq!(
        disp.dispatch_frame(&good, &mut daemon),
        Err(IpcError::ReplayDetected { seq: 1, min_expected: 2 })
    );
}
