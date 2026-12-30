//! TUN gateway connection, A/B server switching, and zero-leak WFP Kill Switch coordination.

use std::path::Path;

use super::ab_switch::SwitchOutcome;
use super::connect_pipe::{build_base_hints, pin_profile_hosts};
use super::tun_gateway::TunGateway;
use crate::app::daemon::controller::DaemonController;
use crate::os::net::tun_os::resolve_profile_ips;
use crate::protocol::ServerProfile;
use crate::storage::store::AppSettingsV2;
use crate::storage::{AppSettings, RouteRule};

const DEFAULT_TUN_MTU: u16 = 1500;

impl DaemonController {
    /// Connects or seamlessly switches to `profile` in full-device TUN mode with atomic WFP updates.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn stage_tun_connect(
        &mut self, dir: &Path, profile: &ServerProfile, settings: &AppSettings,
        v2: &AppSettingsV2, rules: &[RouteRule], was_lockdown: bool,
    ) -> Result<(String, bool), String> {
        let (xray_exe, allowed_dirs, sha3) = self.switcher.resolve_xray_binary(dir)?;
        TunGateway::check_prerequisites(&xray_exe)?;
        let mtu = resolve_tun_mtu(profile, v2);
        let mut hints = build_base_hints(settings, v2);
        if self.tun_gateway.is_active() {
            if self.tun_gateway.is_running() {
                return self.switch_warm_tun(dir, profile, settings, v2, rules, &mut hints, &xray_exe, &allowed_dirs, sha3, mtu);
            }
            self.tun_gateway.stop(None);
        }
        let had_proxy = self.proxy_guard.is_active();
        let target_ips = resolve_profile_ips(profile);
        hints.uplink_interface = query_uplink_alias();
        pin_profile_hosts(&mut hints, profile, &target_ips);
        let outcome = self.switcher.switch_or_start(dir, profile, settings, rules, &hints)?;
        if self.ks.is_desired() {
            if let Err(e) = self.ks_arm_for_tun(0, target_ips, v2.allow_lan, &xray_exe) {
                self.rollback_cold_tun(dir, profile, had_proxy, was_lockdown); return Err(e);
            }
        }
        let (tun_pid, if_idx) = match self.tun_gateway.ensure_started(
            dir, &xray_exe, &allowed_dirs, sha3, profile, settings.socks_port, mtu, &v2.log_level, had_proxy,
        ) {
            Ok(started) => started,
            Err(err) => { self.rollback_cold_tun(dir, profile, had_proxy, was_lockdown); return Err(err); }
        };
        if self.ks.is_desired() {
            let live_ips = self.tun_gateway.bypass_ips().to_vec();
            if let Err(e) = self.ks_arm_for_tun(self.tun_gateway.tun_luid(), live_ips, v2.allow_lan, &xray_exe) {
                return Err(self.abort_tun_ks_error(e));
            }
        }
        if self.proxy_guard.is_active() {
            if let Err(e) = self.proxy_guard.restore_original() {
                return Err(self.abort_tun_ks_error(format!("failed to restore system proxy after TUN start: {e}")));
            }
            self.system_proxy_addr = None;
            self.telemetry.set_proxy_active(false);
            self.tun_gateway.refresh_journal(dir, profile, false);
        }
        Ok((format!("tun[if={if_idx} pid={tun_pid}] + {}", fmt_switch_outcome(&outcome)), true))
    }

    #[allow(clippy::too_many_arguments)]
    fn switch_warm_tun(
        &mut self, dir: &Path, profile: &ServerProfile, settings: &AppSettings, v2: &AppSettingsV2,
        rules: &[RouteRule], hints: &mut crate::storage::config_gen::XrayRuntimeHints,
        xray_exe: &Path, allowed_dirs: &[std::path::PathBuf], sha3: [u8; 64], mtu: u16,
    ) -> Result<(String, bool), String> {
        let (target_ips, added_new) = self.tun_gateway.prepare_bypass_for_switch(profile)?;
        if self.ks.is_desired() {
            let union_ips = self.tun_gateway.bypass_ips().to_vec();
            if let Err(e) = self.ks_arm_for_tun(self.tun_gateway.tun_luid(), union_ips, v2.allow_lan, xray_exe) {
                self.tun_gateway.rollback_bypass_after_failed_switch(&added_new); return Err(e);
            }
        }
        hints.uplink_interface = self.tun_gateway.uplink_alias().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
        pin_profile_hosts(hints, profile, &target_ips);
        let outcome = match self.switcher.switch_or_start(dir, profile, settings, rules, hints) {
            Ok(o) => o,
            Err(err) => {
                self.tun_gateway.rollback_bypass_after_failed_switch(&added_new);
                if self.ks.is_desired() {
                    let rest = self.tun_gateway.bypass_ips().to_vec();
                    if let Err(ke) = self.ks_arm_for_tun(self.tun_gateway.tun_luid(), rest, v2.allow_lan, xray_exe) {
                        let _ = self.enter_crash_lockdown(); return Err(format!("{err}; kill-switch re-arm failed: {ke}"));
                    }
                }
                return Err(err);
            }
        };
        let proxy_active = self.proxy_guard.is_active();
        self.tun_gateway.commit_bypass_after_switch(dir, profile, &target_ips, proxy_active);
        let mut prefix = String::from("tun");
        if matches!(outcome, SwitchOutcome::ColdStart { .. }) {
            let (pid, idx) = self.tun_gateway.ensure_started(
                dir, xray_exe, allowed_dirs, sha3, profile, settings.socks_port, mtu, &v2.log_level, proxy_active,
            ).inspect_err(|_| self.switcher.stop_all())?;
            prefix = format!("tun[if={idx} pid={pid}]");
        }
        if self.ks.is_desired() {
            if let Err(e) = self.ks_arm_for_tun(self.tun_gateway.tun_luid(), target_ips, v2.allow_lan, xray_exe) {
                return Err(self.abort_tun_ks_error(e));
            }
        }
        Ok((format!("{prefix} + {}", fmt_switch_outcome(&outcome)), true))
    }

    fn abort_tun_ks_error(&mut self, err: String) -> String {
        self.tun_gateway.stop(None); self.switcher.stop_all();
        if self.ks.is_desired() { let _ = self.enter_crash_lockdown(); }
        err
    }
    fn rollback_cold_tun(&mut self, dir: &Path, profile: &ServerProfile, had_proxy: bool, was_lockdown: bool) {
        if had_proxy { let _ = self.ks_disarm_to_standby(); self.write_proxy_journal(dir, profile, 0); }
        else { self.switcher.stop_all(); if was_lockdown { let _ = self.ks.arm_lockdown(); self.telemetry.set_kill_switch(self.ks.is_armed()); } }
    }
}

pub(super) fn fmt_switch_outcome(outcome: &SwitchOutcome) -> String {
    match *outcome {
        SwitchOutcome::Seamless { pid, slot, switch_ms, generation } => format!("seamless[{slot}] gen={generation} pid={pid} ({switch_ms}ms)"),
        SwitchOutcome::ColdStart { pid, slot, switch_ms } => format!("xray[{slot}] pid={pid} ({switch_ms}ms)"),
    }
}

fn resolve_tun_mtu(profile: &ServerProfile, v2: &AppSettingsV2) -> u16 {
    profile.get_extra("mtu").and_then(|s| s.parse::<u16>().ok()).filter(|&m| (1280..=9000).contains(&m))
        .unwrap_or_else(|| if (1280..=9000).contains(&v2.mtu) { v2.mtu } else { DEFAULT_TUN_MTU })
}

fn query_uplink_alias() -> Option<String> {
    #[cfg(windows)] {
        let u = crate::os::net::resilience::win_route::query_best_uplink_v4([1, 1, 1, 1]).ok()?;
        crate::os::net::tun_os::resolve_interface_alias(u.interface_index).filter(|a| !a.trim().is_empty())
    }
    #[cfg(target_os = "linux")] {
        crate::os::net::resilience::linux_uplink::detect_physical_uplink(Some(crate::os::net::tun_os::DEFAULT_TUN_NAME))
            .ok().map(|u| u.ifname).filter(|a| !a.trim().is_empty())
    }
    #[cfg(not(any(windows, target_os = "linux")))] { None }
}
