//! Authenticated IPC `CommandHandler` implementation and OS net operations for `DaemonController`.

use std::net::{IpAddr, Ipv4Addr};

use crate::app::daemon::controller::DaemonController;
use crate::app::ui::dashboard::ConnectionPhase;
use crate::ipc::commands::{CommandHandler, IpcCommand, IpcResponse, StatsSnapshot};
use crate::os::net::resilience::NetStateJournal;
use crate::os::net::wfp::KillSwitchConfig;

impl DaemonController {
    fn apply_kill_switch(&mut self, enabled: bool) -> IpcResponse {
        if enabled {
            let cfg = KillSwitchConfig::new(1, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
                .with_dry_run(self.dry_run)
                .with_block_dns_leaks(true);
            match self.kill_switch.arm(&cfg) {
                Ok(n) => {
                    self.telemetry.set_kill_switch(true);
                    self.last_message = format!("Kill-switch armed ({n} rules)");
                    IpcResponse::Ok { message: self.last_message.clone() }
                }
                Err(e) => IpcResponse::Error { code: 500, message: e.to_string() },
            }
        } else {
            match self.kill_switch.disarm() {
                Ok(()) => {
                    self.telemetry.set_kill_switch(false);
                    self.last_message = "Kill-switch disarmed".to_string();
                    IpcResponse::Ok { message: self.last_message.clone() }
                }
                Err(e) => IpcResponse::Error { code: 500, message: e.to_string() },
            }
        }
    }

    fn apply_system_proxy(&mut self, host_port: Option<String>) -> IpcResponse {
        match host_port {
            Some(addr) => match self.proxy_guard.enable_http_proxy(&addr, "") {
                Ok(()) => {
                    self.system_proxy_addr = Some(addr.clone());
                    self.telemetry.set_proxy_active(true);
                    self.last_message = format!("System proxy set to {addr}");
                    IpcResponse::Ok { message: self.last_message.clone() }
                }
                Err(e) => IpcResponse::Error { code: 500, message: e.to_string() },
            },
            None => match self.proxy_guard.restore_original() {
                Ok(()) => {
                    self.system_proxy_addr = None;
                    self.telemetry.set_proxy_active(false);
                    self.last_message = "System proxy restored".to_string();
                    IpcResponse::Ok { message: self.last_message.clone() }
                }
                Err(e) => IpcResponse::Error { code: 500, message: e.to_string() },
            },
        }
    }
    /// Stops any active TUN gateway, relay/core slot, restores system proxy, and disarms kill-switch.
    pub(super) fn teardown_session(&mut self) {
        self.tun_gateway.stop(None);
        self.switcher.stop_all();
        if self.proxy_guard.is_active() { let _ = self.proxy_guard.restore_original(); }
        self.system_proxy_addr = None;
        self.telemetry.set_proxy_active(false);
        if self.kill_switch.is_armed() { let _ = self.kill_switch.disarm(); }
        self.telemetry.set_kill_switch(false);
        self.telemetry.reset_session();
        self.active_profile = None;
        self.tun_mode = false;
        if !self.dry_run {
            if let Some(ref dir) = self.data_dir { let _ = NetStateJournal::remove(dir); }
        }
    }
}

impl Drop for DaemonController {
    fn drop(&mut self) {
        self.teardown_session();
    }
}

impl CommandHandler for DaemonController {
    fn handle(&mut self, cmd: IpcCommand) -> IpcResponse {
        self.telemetry.inc_ipc();
        match cmd {
            IpcCommand::Ping => IpcResponse::Pong,
            IpcCommand::Status => {
                let core_dead = self.switcher.is_active() && !self.switcher.is_core_running();
                let tun_dead = self.tun_gateway.is_active() && !self.tun_gateway.is_running();
                if core_dead || tun_dead {
                    self.teardown_session();
                    self.last_message = if tun_dead {
                        "TUN gateway exited unexpectedly; routes restored".to_string()
                    } else {
                        "Xray core exited unexpectedly; system proxy restored".to_string()
                    };
                }
                IpcResponse::Status {
                    connected: self.telemetry.phase() == ConnectionPhase::Connected,
                    active_profile: self.active_profile.clone(),
                    tun_mode: self.tun_mode,
                    kill_switch: self.kill_switch.is_armed(),
                    system_proxy: self.system_proxy_addr.clone(),
                }
            }
            IpcCommand::Connect { profile_id, tun_mode } => {
                self.connect_profile(profile_id, tun_mode)
            }
            IpcCommand::Disconnect => {
                self.teardown_session();
                self.last_message = "Disconnected cleanly".to_string();
                IpcResponse::Ok { message: self.last_message.clone() }
            }
            IpcCommand::SetKillSwitch { enabled } => self.apply_kill_switch(enabled),
            IpcCommand::SetSystemProxy { host_port } => self.apply_system_proxy(host_port),
            IpcCommand::GetStats => {
                let s = self.telemetry.snapshot();
                let (bytes_tx, bytes_rx, active_connections) = match self.switcher.relay_stats() {
                    Some(rs) => (rs.bytes_tx, rs.bytes_rx, rs.active_conns as u32),
                    None => (s.tx_bytes, s.rx_bytes, u32::from(s.phase == ConnectionPhase::Connected)),
                };
                IpcResponse::Stats(StatsSnapshot {
                    bytes_tx,
                    bytes_rx,
                    active_connections,
                    uptime_secs: self.started_at.elapsed().as_secs(),
                })
            }
            IpcCommand::ReloadRoutes => {
                self.router.set_bypass_lan(true);
                self.last_message = "Routing tables reloaded".to_string();
                IpcResponse::Ok { message: self.last_message.clone() }
            }
            IpcCommand::Shutdown => {
                self.teardown_session();
                self.shutdown_requested = true;
                self.last_message = "Daemon shutting down".to_string();
                IpcResponse::Ok { message: self.last_message.clone() }
            }
            other => self.handle_v2(other),
        }
    }
}
