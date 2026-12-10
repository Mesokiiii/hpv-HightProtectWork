//! `DaemonController` Kill Switch IPC, TUN WFP coordination, WAL sync, and Crash Lockdown logic.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::app::daemon::controller::DaemonController;
use crate::app::ui::dashboard::ConnectionPhase;
use crate::ipc::commands::IpcResponse;
use crate::os::net::resilience::journal::FLAG_WFP_ARMED;
use crate::os::net::resilience::{current_boot_epoch_secs, NetStateJournal};
use crate::storage::ProfileStore;

const LOCKDOWN_MSG: &str = "Kill Switch сработал (Lockdown): туннель прервался, трафик заблокирован";

impl DaemonController {
    /// Handles `IpcCommand::SetKillSwitch`, persisting policy without clobbering UI settings.
    pub(in crate::app::daemon) fn apply_kill_switch(&mut self, enabled: bool) -> IpcResponse {
        if !enabled {
            return match self.ks.disarm_off() {
                Ok(()) => {
                    self.telemetry.set_kill_switch(false);
                    self.persist_kill_switch(false);
                    if !self.dry_run && self.telemetry.phase() != ConnectionPhase::Connected {
                        if let Some(ref dir) = self.data_dir { let _ = NetStateJournal::remove(dir); }
                    }
                    self.last_message = "Kill-switch disarmed".to_string();
                    IpcResponse::Ok { message: self.last_message.clone() }
                }
                Err(e) => IpcResponse::Error { code: 500, message: e },
            };
        }
        if self.dry_run {
            let res = self.ks.arm_dry_run();
            return self.finish_ks_enable(res);
        }
        if self.tun_gateway.is_active() && self.tun_gateway.tun_luid() != 0 {
            let (allow_lan, apps) = (self.load_allow_lan(), self.resolve_xray_app_paths());
            let (luid, servers) = (self.tun_gateway.tun_luid(), self.tun_gateway.bypass_ips().to_vec());
            let res = self.ks.arm_live(luid, servers, allow_lan, apps);
            return self.finish_ks_enable(res);
        }
        self.ks.set_desired(true);
        if self.ks.is_armed() && !self.ks.is_lockdown() {
            let _ = self.ks.disarm_to_standby();
            self.telemetry.set_kill_switch(false);
        }
        self.persist_kill_switch(true);
        self.last_message = "Kill-switch standby (arms automatically when TUN connects)".to_string();
        IpcResponse::Ok { message: self.last_message.clone() }
    }

    fn finish_ks_enable(&mut self, res: Result<usize, String>) -> IpcResponse {
        match res {
            Ok(n) => {
                self.ks.set_desired(true);
                self.persist_kill_switch(true);
                self.telemetry.set_kill_switch(true);
                self.last_message = format!("Kill-switch armed ({n} rules)");
                IpcResponse::Ok { message: self.last_message.clone() }
            }
            Err(e) => IpcResponse::Error { code: 500, message: e },
        }
    }

    /// Atomically arms or updates live WFP filters during TUN startup / A/B switch.
    pub(in crate::app::daemon) fn ks_arm_for_tun(
        &mut self, tun_luid: u64, vpn_servers: Vec<IpAddr>, allow_lan: bool, xray_exe: &Path,
    ) -> Result<usize, String> {
        let n = self.ks.arm_live(tun_luid, vpn_servers, allow_lan, vec![xray_exe.to_path_buf()])?;
        self.telemetry.set_kill_switch(true);
        Ok(n)
    }

    /// Disarms live WFP back to `Standby` (if desired) or `Off`, keeping user policy intact.
    pub(in crate::app::daemon) fn ks_disarm_to_standby(&mut self) {
        if self.ks.is_armed() || self.ks.is_lockdown() { let _ = self.ks.disarm_to_standby(); }
        self.telemetry.set_kill_switch(false);
    }

    /// Polls core & TUN liveness; enters `Lockdown` on unexpected TUN death when desired.
    pub fn check_liveness(&mut self) {
        let core_dead = self.switcher.is_active() && !self.switcher.is_core_running();
        let tun_dead = self.tun_gateway.is_active() && !self.tun_gateway.is_running();
        if !core_dead && !tun_dead { return; }
        if !self.dry_run && self.tun_mode && self.ks.is_desired() {
            self.enter_crash_lockdown();
        } else {
            self.teardown_session();
            self.last_message = if tun_dead { "TUN gateway exited unexpectedly; routes restored" }
                else { "Xray core exited unexpectedly; system proxy restored" }.to_string();
        }
    }

    /// Transitions atomically into strict loopback-only `Lockdown`, preserving `active_profile`.
    pub(in crate::app::daemon) fn enter_crash_lockdown(&mut self) {
        let _ = self.ks.arm_lockdown();
        self.ks.set_last_profile(self.active_profile.clone());
        self.reset_dataplane_in_lockdown();
        self.last_message = LOCKDOWN_MSG.to_string();
    }

    /// Stops partial connect artifacts after a failed reconnect while preserving `Lockdown`.
    pub(in crate::app::daemon) fn teardown_keeping_lockdown(&mut self) {
        if !self.ks.is_lockdown() { let _ = self.ks.arm_lockdown(); }
        self.reset_dataplane_in_lockdown();
    }

    /// Reloads latest WAL records (including UI-saved `settings` + `settings_v2`) if on disk.
    pub(in crate::app::daemon) fn sync_profiles_from_wal(&mut self) {
        if let Some(ref dir) = self.data_dir {
            if let Ok(fresh) = ProfileStore::open(dir.join("profiles.wal")) { self.profiles = fresh; }
        }
    }

    fn reset_dataplane_in_lockdown(&mut self) {
        self.telemetry.set_kill_switch(self.ks.is_armed());
        self.tun_gateway.stop(None);
        self.switcher.stop_all();
        if self.proxy_guard.is_active() { let _ = self.proxy_guard.restore_original(); }
        (self.system_proxy_addr, self.tun_mode) = (None, false);
        self.telemetry.set_proxy_active(false);
        self.telemetry.reset_session();
        if !self.dry_run {
            if let Some(ref dir) = self.data_dir {
                let _ = NetStateJournal {
                    flags: FLAG_WFP_ARMED, owner_pid: std::process::id(),
                    boot_epoch_secs: current_boot_epoch_secs(), ..NetStateJournal::default()
                }.save_atomic(dir);
            }
        }
    }

    fn persist_kill_switch(&mut self, enabled: bool) {
        self.sync_profiles_from_wal();
        let mut s = self.profiles.settings().clone();
        s.kill_switch = enabled;
        let _ = self.profiles.save_settings(s);
    }

    fn load_allow_lan(&self) -> bool {
        self.data_dir.as_deref().and_then(|d| ProfileStore::open(d.join("profiles.wal")).ok())
            .map_or_else(|| self.profiles.settings_v2_or_default().allow_lan, |s| s.settings_v2_or_default().allow_lan)
    }

    fn resolve_xray_app_paths(&mut self) -> Vec<PathBuf> {
        self.data_dir.clone().and_then(|d| self.switcher.resolve_xray_binary(&d).ok())
            .map(|(exe, _, _)| vec![exe]).unwrap_or_default()
    }
}
