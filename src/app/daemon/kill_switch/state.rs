//! Pure Kill Switch state machine (`Off | Standby | Armed | Lockdown`) wrapping WFP `KillSwitch`.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use crate::os::net::wfp::{KillSwitch, KillSwitchConfig};

/// Live operational state of the daemon Kill Switch policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::app::daemon) enum KillSwitchMode {
    /// Policy disabled; WFP disarmed.
    Off,
    /// Policy enabled (`desired = true`), awaiting live TUN connection; WFP disarmed.
    Standby,
    /// WFP actively armed for the running TUN tunnel (or dry-run session).
    Armed,
    /// Tunnel died unexpectedly while desired; strict loopback-only WFP block active.
    Lockdown,
}

/// Manages desired Kill Switch policy, live WFP filter session, and crash-lockdown recovery state.
pub(in crate::app::daemon) struct DaemonKillSwitch {
    inner: KillSwitch,
    desired: bool,
    mode: KillSwitchMode,
    last_profile_id: Option<String>,
    dry_run: bool,
}

impl DaemonKillSwitch {
    /// Creates a Kill Switch initialized from persisted `desired` policy.
    pub(in crate::app::daemon) fn new(desired: bool, dry_run: bool) -> Self {
        let inner = if dry_run { KillSwitch::new_dry_run() } else { KillSwitch::new_live() };
        let mode = if desired { KillSwitchMode::Standby } else { KillSwitchMode::Off };
        Self { inner, desired, mode, last_profile_id: None, dry_run }
    }

    #[inline]
    pub(in crate::app::daemon) const fn is_desired(&self) -> bool { self.desired }

    #[cfg_attr(not(test), allow(dead_code))]
    #[inline]
    pub(in crate::app::daemon) const fn mode(&self) -> KillSwitchMode { self.mode }

    #[inline]
    pub(in crate::app::daemon) const fn is_armed(&self) -> bool { self.inner.is_armed() }

    #[inline]
    pub(in crate::app::daemon) const fn is_lockdown(&self) -> bool {
        matches!(self.mode, KillSwitchMode::Lockdown)
    }

    /// Updates user policy intent without mutating live WFP state directly.
    pub(in crate::app::daemon) fn set_desired(&mut self, desired: bool) {
        self.desired = desired;
        if desired && self.mode == KillSwitchMode::Off {
            self.mode = KillSwitchMode::Standby;
        } else if !desired && self.mode == KillSwitchMode::Standby {
            self.mode = KillSwitchMode::Off;
        }
    }

    /// Remembers the last connected profile ID for one-click Lockdown reconnect.
    pub(in crate::app::daemon) fn set_last_profile(&mut self, id: Option<String>) {
        self.last_profile_id = id;
    }

    #[inline]
    pub(in crate::app::daemon) fn last_profile(&self) -> Option<&str> {
        self.last_profile_id.as_deref()
    }

    /// Arms in-memory dry-run WFP ruleset (used by unit/integration tests without Admin).
    pub(in crate::app::daemon) fn arm_dry_run(&mut self) -> Result<usize, String> {
        let cfg = KillSwitchConfig::new(1, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            .with_dry_run(true)
            .with_block_dns_leaks(true);
        let n = self.inner.arm(&cfg).map_err(|e| e.to_string())?;
        self.mode = KillSwitchMode::Armed;
        Ok(n)
    }

    /// Atomically arms or re-arms live WFP rules for TUN pre-arm, active TUN, or A/B switch.
    pub(in crate::app::daemon) fn arm_live(
        &mut self,
        tun_luid: u64,
        vpn_servers: Vec<IpAddr>,
        allow_lan: bool,
        allowed_app_paths: Vec<PathBuf>,
    ) -> Result<usize, String> {
        let cfg = KillSwitchConfig::new(tun_luid, vpn_servers)
            .with_dry_run(self.dry_run)
            .with_allow_lan(allow_lan)
            .with_allowed_app_paths(allowed_app_paths)
            .with_block_dns_leaks(true);
        let n = self.inner.arm(&cfg).map_err(|e| e.to_string())?;
        self.mode = KillSwitchMode::Armed;
        Ok(n)
    }

    /// Atomically arms strict loopback-only Lockdown (no TUN LUID, no servers, no apps, no LAN).
    pub(in crate::app::daemon) fn arm_lockdown(&mut self) -> Result<usize, String> {
        let cfg = KillSwitchConfig::new(0, Vec::new())
            .with_dry_run(self.dry_run)
            .with_allow_lan(false)
            .with_allowed_app_paths(Vec::new())
            .with_block_dns_leaks(true)
            .with_allow_loopback(true);
        let n = self.inner.arm(&cfg).map_err(|e| e.to_string())?;
        self.mode = KillSwitchMode::Lockdown;
        Ok(n)
    }

    /// Disarms WFP while preserving `desired` (`Standby` if desired, else `Off`).
    pub(in crate::app::daemon) fn disarm_to_standby(&mut self) -> Result<(), String> {
        self.inner.disarm().map_err(|e| e.to_string())?;
        self.mode = if self.desired { KillSwitchMode::Standby } else { KillSwitchMode::Off };
        Ok(())
    }

    /// Disarms WFP, clears `Lockdown`, and disables user policy (`Off`).
    pub(in crate::app::daemon) fn disarm_off(&mut self) -> Result<(), String> {
        self.inner.disarm().map_err(|e| e.to_string())?;
        self.desired = false;
        self.mode = KillSwitchMode::Off;
        Ok(())
    }
}
