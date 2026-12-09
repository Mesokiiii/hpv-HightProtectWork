//! TUN gateway connection and server switching.

use std::path::Path;

use super::ab_switch::SwitchOutcome;
use super::tun_gateway::TunGateway;
use crate::app::daemon::controller::DaemonController;
use crate::protocol::ServerProfile;
use crate::storage::{AppSettings, RouteRule};

const DEFAULT_TUN_MTU: u16 = 1500;

impl DaemonController {
    /// Connects or seamlessly switches to `profile` in full-device TUN mode.
    ///
    /// Prerequisites (`xray.exe`, `wintun.dll`, elevation) are verified before touching any
    /// running session so failures like `TUN_NEEDS_ADMIN` never disrupt an active Proxy session.
    pub(super) fn stage_tun_connect(
        &mut self,
        dir: &Path,
        profile: &ServerProfile,
        settings: &AppSettings,
        rules: &[RouteRule],
    ) -> Result<(String, bool), String> {
        let (xray_exe, allowed_dirs, sha3) = self.switcher.resolve_xray_binary(dir)?;
        TunGateway::check_prerequisites(&xray_exe)?;
        let mtu = resolve_tun_mtu(profile);

        // Active TUN gateway: add server bypass route before swapping Xray slot.
        if self.tun_gateway.is_active() {
            if self.tun_gateway.is_running() {
                let (target_ips, added_new) = self.tun_gateway.prepare_bypass_for_switch(profile)?;
                return match self.switcher.switch_or_start(dir, profile, settings, rules) {
                    Ok(outcome) => {
                        let proxy_active = self.proxy_guard.is_active();
                        self.tun_gateway.commit_bypass_after_switch(dir, profile, &target_ips, proxy_active);
                        if matches!(outcome, SwitchOutcome::ColdStart { .. }) {
                            let (tun_pid, if_idx) = match self.tun_gateway.ensure_started(
                                dir, &xray_exe, &allowed_dirs, sha3, profile, settings.socks_port, mtu, proxy_active,
                            ) {
                                Ok(started) => started,
                                Err(err) => {
                                    self.switcher.stop_all();
                                    return Err(err);
                                }
                            };
                            return Ok((
                                format!("tun[if={if_idx} pid={tun_pid}] + {}", fmt_switch_outcome(&outcome)),
                                true,
                            ));
                        }
                        Ok((format!("tun + {}", fmt_switch_outcome(&outcome)), true))
                    }
                    Err(err) => {
                        self.tun_gateway.rollback_bypass_after_failed_switch(&added_new);
                        Err(err)
                    }
                };
            }
            self.tun_gateway.stop(None);
        }

        // Cold TUN start or upgrade from system proxy mode.
        let had_proxy = self.proxy_guard.is_active();
        let outcome = self.switcher.switch_or_start(dir, profile, settings, rules)?;
        let (tun_pid, if_idx) = match self.tun_gateway.ensure_started(
            dir, &xray_exe, &allowed_dirs, sha3, profile, settings.socks_port, mtu, had_proxy,
        ) {
            Ok(started) => started,
            Err(err) => {
                if had_proxy {
                    self.write_proxy_journal(dir, profile, 0);
                } else {
                    self.switcher.stop_all();
                }
                return Err(err);
            }
        };

        // Restore system proxy only after TUN is routing.
        if self.proxy_guard.is_active() && self.proxy_guard.restore_original().is_ok() {
            self.system_proxy_addr = None;
            self.telemetry.set_proxy_active(false);
            self.tun_gateway.refresh_journal(dir, profile, false);
        }

        let detail = format!("tun[if={if_idx} pid={tun_pid}] + {}", fmt_switch_outcome(&outcome));
        Ok((detail, true))
    }
}

/// Formats a compact human-readable description of an A/B `SwitchOutcome`.
pub(super) fn fmt_switch_outcome(outcome: &SwitchOutcome) -> String {
    match *outcome {
        SwitchOutcome::Seamless { pid, slot, switch_ms, generation } => {
            format!("seamless[{slot}] gen={generation} pid={pid} ({switch_ms}ms)")
        }
        SwitchOutcome::ColdStart { pid, slot, switch_ms } => {
            format!("xray[{slot}] pid={pid} ({switch_ms}ms)")
        }
    }
}

#[inline]
fn resolve_tun_mtu(profile: &ServerProfile) -> u16 {
    profile
        .get_extra("mtu")
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&m| (1280..=9000).contains(&m))
        .unwrap_or(DEFAULT_TUN_MTU)
}
