//! Liveness polling and strict loopback-only Crash Lockdown transitions.

use super::ops::LOCKDOWN_MSG;
use crate::app::daemon::controller::DaemonController;
use crate::os::net::resilience::journal::{FLAG_PROXY_MUTATED, FLAG_WFP_ARMED};
use crate::os::net::resilience::{current_boot_epoch_secs, NetStateJournal};

impl DaemonController {
    /// Polls core & TUN liveness; enters `Lockdown` on unexpected TUN death when desired.
    pub fn check_liveness(&mut self) {
        let core_dead = self.switcher.is_active() && !self.switcher.is_core_running();
        let tun_dead = self.tun_gateway.is_active() && !self.tun_gateway.is_running();
        if !core_dead && !tun_dead { return; }
        if !self.dry_run && self.tun_mode && self.ks.is_desired() {
            if let Err(e) = self.enter_crash_lockdown() {
                self.last_message = format!("Kill Switch lockdown error: {e}");
            }
        } else {
            let err = self.teardown_session().err();
            self.last_message = match (tun_dead, err) {
                (true, None) => "TUN gateway exited unexpectedly; routes restored".to_string(),
                (false, None) => "Xray core exited unexpectedly; system proxy restored".to_string(),
                (true, Some(e)) => format!("TUN gateway exited; cleanup incomplete: {e}"),
                (false, Some(e)) => format!("Xray core exited; cleanup incomplete: {e}"),
            };
        }
    }

    /// Transitions atomically into strict loopback-only `Lockdown`, preserving `active_profile`.
    pub(in crate::app::daemon) fn enter_crash_lockdown(&mut self) -> Result<(), String> {
        let arm_res = self.ks.arm_lockdown();
        self.ks.set_last_profile(self.active_profile.clone());
        let reset_res = self.reset_dataplane_in_lockdown();
        match (arm_res, reset_res) {
            (Ok(_), Ok(())) => {
                self.last_message = LOCKDOWN_MSG.to_string();
                Ok(())
            }
            (Err(ae), Ok(())) => {
                self.last_message = format!("Kill Switch lockdown failed: {ae}");
                Err(ae)
            }
            (Ok(_), Err(re)) => {
                self.last_message = format!("{LOCKDOWN_MSG} ({re})");
                Err(re)
            }
            (Err(ae), Err(re)) => {
                let msg = format!("lockdown failed: {ae}; {re}");
                self.last_message = msg.clone();
                Err(msg)
            }
        }
    }

    /// Stops partial connect artifacts after a failed reconnect while preserving `Lockdown`.
    pub(in crate::app::daemon) fn teardown_keeping_lockdown(&mut self) -> Result<(), String> {
        let arm_res = if !self.ks.is_lockdown() { self.ks.arm_lockdown().map(|_| ()) } else { Ok(()) };
        let reset_res = self.reset_dataplane_in_lockdown();
        match (arm_res, reset_res) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(ae), Ok(())) => Err(ae),
            (Ok(()), Err(re)) => Err(re),
            (Err(ae), Err(re)) => Err(format!("{ae}; {re}")),
        }
    }

    fn reset_dataplane_in_lockdown(&mut self) -> Result<(), String> {
        self.telemetry.set_kill_switch(self.ks.is_armed());
        self.tun_gateway.stop(None);
        self.switcher.stop_all();
        let mut proxy_err = None;
        if self.proxy_guard.is_active() {
            match self.proxy_guard.restore_original() {
                Ok(()) => {
                    self.system_proxy_addr = None;
                    self.telemetry.set_proxy_active(false);
                }
                Err(e) => proxy_err = Some(format!("proxy restore failed: {e}")),
            }
        } else {
            self.system_proxy_addr = None;
            self.telemetry.set_proxy_active(false);
        }
        self.tun_mode = false;
        self.telemetry.reset_session();
        if !self.dry_run {
            if let Some(ref dir) = self.data_dir {
                let prev = NetStateJournal::load(dir).ok().flatten();
                let mut flags = FLAG_WFP_ARMED;
                if proxy_err.is_some() { flags |= FLAG_PROXY_MUTATED; }
                let (en, srv, byp) = prev.map_or((false, String::new(), String::new()), |j| {
                    (j.orig_proxy_enabled, j.orig_proxy_server, j.orig_proxy_bypass)
                });
                let _ = NetStateJournal {
                    flags, owner_pid: std::process::id(),
                    boot_epoch_secs: current_boot_epoch_secs(),
                    orig_proxy_enabled: en, orig_proxy_server: srv, orig_proxy_bypass: byp,
                    ..NetStateJournal::default()
                }.save_atomic(dir);
            }
        }
        proxy_err.map_or(Ok(()), Err)
    }
}
