//! Authenticated IPC `CommandHandler` implementation and session teardown for `DaemonController`.

#[path = "handler_net.rs"]
mod handler_net;

use crate::app::daemon::controller::DaemonController;
use crate::app::ui::dashboard::ConnectionPhase;
use crate::ipc::commands::{CommandHandler, IpcCommand, IpcResponse, StatsSnapshot};
use crate::os::net::resilience::NetStateJournal;

impl DaemonController {
    /// Stops TUN/core slots, restores system proxy, and disarms kill-switch.
    /// Preserves `NetStateJournal` if proxy restore or WFP disarm failed.
    pub(super) fn teardown_session(&mut self) -> Result<(), String> {
        self.tun_gateway.stop(None);
        self.switcher.stop_all();
        let mut errs = Vec::new();
        if self.proxy_guard.is_active() {
            match self.proxy_guard.restore_original() {
                Ok(()) => { self.system_proxy_addr = None; self.telemetry.set_proxy_active(false); }
                Err(e) => errs.push(format!("proxy restore: {e}")),
            }
        } else {
            self.system_proxy_addr = None;
            self.telemetry.set_proxy_active(false);
        }
        if let Err(e) = self.ks_disarm_to_standby() { errs.push(format!("kill-switch disarm: {e}")); }
        self.telemetry.reset_session();
        self.active_profile = None;
        self.tun_mode = false;
        if errs.is_empty() && !self.dry_run {
            if let Some(ref dir) = self.data_dir { let _ = NetStateJournal::remove(dir); }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs.join("; ")) }
    }
}

impl Drop for DaemonController {
    fn drop(&mut self) { let _ = self.teardown_session(); }
}

impl CommandHandler for DaemonController {
    fn handle(&mut self, cmd: IpcCommand) -> IpcResponse {
        self.telemetry.inc_ipc();
        match cmd {
            IpcCommand::Ping => IpcResponse::Pong,
            IpcCommand::Status => {
                self.check_liveness();
                IpcResponse::Status {
                    connected: self.telemetry.phase() == ConnectionPhase::Connected,
                    active_profile: self.active_profile.clone(), tun_mode: self.tun_mode,
                    kill_switch: self.ks.is_armed(), kill_switch_desired: self.ks.is_desired(),
                    kill_switch_lockdown: self.ks.is_lockdown(), system_proxy: self.system_proxy_addr.clone(),
                }
            }
            IpcCommand::Connect { profile_id, tun_mode } => self.connect_profile(profile_id, tun_mode),
            IpcCommand::Disconnect => match self.teardown_session() {
                Ok(()) => { self.last_message = "Disconnected cleanly".into(); IpcResponse::Ok { message: self.last_message.clone() } }
                Err(e) => { self.last_message = format!("Disconnect incomplete: {e}"); IpcResponse::Error { code: 500, message: self.last_message.clone() } }
            },
            IpcCommand::SetKillSwitch { enabled } => self.apply_kill_switch(enabled),
            IpcCommand::SetSystemProxy { host_port } => self.apply_system_proxy(host_port),
            IpcCommand::GetStats => {
                let s = self.telemetry.snapshot();
                let (bytes_tx, bytes_rx, active_connections) = match self.switcher.relay_stats() {
                    Some(rs) => (rs.bytes_tx, rs.bytes_rx, rs.active_conns as u32),
                    None => (s.tx_bytes, s.rx_bytes, u32::from(s.phase == ConnectionPhase::Connected)),
                };
                IpcResponse::Stats(StatsSnapshot { bytes_tx, bytes_rx, active_connections, uptime_secs: self.started_at.elapsed().as_secs() })
            }
            IpcCommand::ReloadRoutes => self.reload_routes(),
            IpcCommand::Shutdown => {
                let res = self.teardown_session();
                self.shutdown_requested = true;
                match res {
                    Ok(()) => { self.last_message = "Daemon shutting down".into(); IpcResponse::Ok { message: self.last_message.clone() } }
                    Err(e) => { self.last_message = format!("Daemon shutting down (cleanup error: {e})"); IpcResponse::Error { code: 500, message: self.last_message.clone() } }
                }
            }
            other => self.handle_v2(other),
        }
    }
}
