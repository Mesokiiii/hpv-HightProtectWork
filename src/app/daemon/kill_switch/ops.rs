//! `DaemonController` Kill Switch IPC, TUN WFP arming/disarming, and WAL settings sync.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::app::daemon::controller::DaemonController;
use crate::app::ui::dashboard::ConnectionPhase;
use crate::ipc::commands::IpcResponse;
use crate::os::net::resilience::NetStateJournal;
use crate::storage::ProfileStore;

pub(super) const LOCKDOWN_MSG: &str =
    "Kill Switch сработал (Lockdown): туннель прервался, трафик заблокирован";

impl DaemonController {
    /// Handles `IpcCommand::SetKillSwitch`, persisting policy without clobbering UI settings.
    pub(in crate::app::daemon) fn apply_kill_switch(&mut self, enabled: bool) -> IpcResponse {
        if !enabled {
            return match self.ks.disarm_off() {
                Ok(()) => {
                    self.telemetry.set_kill_switch(false);
                    self.persist_kill_switch(false);
                    if !self.dry_run
                        && self.telemetry.phase() != ConnectionPhase::Connected
                        && !self.proxy_guard.is_active()
                        && !self.tun_gateway.is_active()
                    {
                        if let Some(ref dir) = self.data_dir { let _ = NetStateJournal::remove(dir); }
                    }
                    self.last_message = "Kill-switch disarmed".to_string();
                    IpcResponse::Ok { message: self.last_message.clone() }
                }
                Err(e) => {
                    self.telemetry.set_kill_switch(self.ks.is_armed());
                    IpcResponse::Error { code: 500, message: e }
                }
            };
        }
        if self.ks.is_lockdown() {
            self.ks.set_desired(true);
            self.persist_kill_switch(true);
            self.telemetry.set_kill_switch(self.ks.is_armed());
            self.last_message = LOCKDOWN_MSG.to_string();
            return IpcResponse::Ok { message: self.last_message.clone() };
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
        if self.ks.is_armed() {
            if let Err(e) = self.ks.disarm_to_standby() {
                self.telemetry.set_kill_switch(self.ks.is_armed());
                return IpcResponse::Error { code: 500, message: e };
            }
            self.telemetry.set_kill_switch(false);
        }
        self.ks.set_desired(true);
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
            Err(e) => {
                self.telemetry.set_kill_switch(self.ks.is_armed());
                IpcResponse::Error { code: 500, message: e }
            }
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
    pub(in crate::app::daemon) fn ks_disarm_to_standby(&mut self) -> Result<(), String> {
        if self.ks.is_armed() || self.ks.is_lockdown() {
            if let Err(e) = self.ks.disarm_to_standby() {
                self.telemetry.set_kill_switch(self.ks.is_armed());
                return Err(e);
            }
        }
        self.telemetry.set_kill_switch(false);
        Ok(())
    }

    /// Reloads latest WAL records (including UI-saved `settings` + `settings_v2`) if on disk.
    pub(in crate::app::daemon) fn sync_profiles_from_wal(&mut self) {
        if let Some(ref dir) = self.data_dir {
            if let Ok(fresh) = ProfileStore::open(dir.join("profiles.wal")) { self.profiles = fresh; }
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
