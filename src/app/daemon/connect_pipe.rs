//! Daemon connection lifecycle coordinating Xray switching, TUN, Kill Switch, and system proxy.

use std::net::IpAddr;
use std::path::Path;

use super::ab_switch::SwitchOutcome;
use super::connect_tun::fmt_switch_outcome;
use crate::app::daemon::controller::DaemonController;
use crate::app::ui::dashboard::ConnectionPhase;
use crate::ipc::commands::IpcResponse;
use crate::os::net::resilience::journal::{FLAG_PROXY_MUTATED, FLAG_ROUTES_MUTATED, FLAG_TUN_ACTIVE};
use crate::os::net::resilience::{current_boot_epoch_secs, NetStateJournal};
use crate::os::net::tun_os::resolve_profile_ips;
use crate::protocol::{ProxyKind, ServerProfile};
use crate::storage::config_gen::{generate_xray_config_with_hints, XrayRuntimeHints};
use crate::storage::store::AppSettingsV2;
use crate::storage::{AppSettings, ProfileStore, RouteRule, RouteRuleStore};

impl DaemonController {
    /// Connects or seamlessly switches to `profile_id` without tearing down an active session first.
    pub(super) fn connect_profile(&mut self, profile_id: String, tun_mode: bool) -> IpcResponse {
        let (was_connected, was_lockdown) = (self.telemetry.phase() == ConnectionPhase::Connected, self.ks.is_lockdown());
        let Some(profile) = self.profiles.find_by_tag(&profile_id).cloned() else {
            if self.dry_run && !was_lockdown && !was_connected { return self.finish_connect(profile_id, tun_mode, "dry-run"); }
            return IpcResponse::Error { code: 404, message: format!("profile '{profile_id}' not found") };
        };
        let (detail, effective_tun) = match self.stage_and_start_core(&profile, tun_mode, was_lockdown) {
            Ok(res) => res,
            Err(err) => {
                if was_connected && (self.switcher.is_active() || self.tun_gateway.is_active()) {
                    let msg = if err.starts_with("TUN_NEEDS_ADMIN") || err.starts_with("TUN_NO_WINTUN") { err }
                        else { format!("Не удалось переключиться (текущее подключение сохранено): {err}") };
                    return IpcResponse::Error { code: 500, message: msg };
                }
                if was_lockdown || self.ks.is_lockdown() { let _ = self.teardown_keeping_lockdown(); }
                else { let _ = self.teardown_session(); }
                return IpcResponse::Error { code: 500, message: err };
            }
        };
        self.finish_connect(profile.id, effective_tun, &detail)
    }

    fn finish_connect(&mut self, id: String, tun_mode: bool, detail: &str) -> IpcResponse {
        (self.active_profile, self.tun_mode) = (Some(id.clone()), tun_mode);
        self.ks.set_last_profile(Some(id.clone()));
        let ep = self.telemetry.bump_epoch();
        self.telemetry.set_phase(ConnectionPhase::Connected);
        self.last_message = format!("Connected to {id} (epoch {ep}, {detail})");
        IpcResponse::Ok { message: self.last_message.clone() }
    }

    fn stage_and_start_core(
        &mut self, profile: &ServerProfile, tun_mode: bool, was_lockdown: bool,
    ) -> Result<(String, bool), String> {
        if matches!(profile.kind, ProxyKind::PqNative | ProxyKind::WireGuard | ProxyKind::Hysteria2) {
            return Err("protocol not yet implemented".to_string());
        }
        let Some(dir) = self.data_dir.clone() else {
            return if self.dry_run { Ok(("dry-run in-memory profile".to_string(), tun_mode)) }
                else { Err("daemon data_dir is not configured".to_string()) };
        };
        let (settings, v2, rules) = self.load_settings_and_rules(&dir);
        if self.dry_run { return stage_dry_run_config(&dir, profile, &settings, &v2, &rules, tun_mode); }
        if tun_mode { return self.stage_tun_connect(&dir, profile, &settings, &v2, &rules, was_lockdown); }
        self.stage_proxy_connect(&dir, profile, &settings, &v2, &rules)
    }

    fn stage_proxy_connect(
        &mut self, dir: &Path, profile: &ServerProfile, settings: &AppSettings, v2: &AppSettingsV2, rules: &[RouteRule],
    ) -> Result<(String, bool), String> {
        let (was_tun, ips) = (self.tun_gateway.is_active(), resolve_profile_ips(profile));
        let mut hints = build_base_hints(settings, v2);
        pin_profile_hosts(&mut hints, profile, &ips);
        let outcome = self.switcher.switch_or_start(dir, profile, settings, rules, &hints)?;
        let proxy_addr = format!("127.0.0.1:{}", settings.http_port);
        if !self.proxy_guard.is_active() || self.system_proxy_addr.as_deref() != Some(proxy_addr.as_str()) {
            self.write_proxy_journal(dir, profile, if was_tun { FLAG_ROUTES_MUTATED | FLAG_TUN_ACTIVE } else { 0 });
            if let Err(e) = self.proxy_guard.enable_http_proxy(&proxy_addr, "") {
                if was_tun { let _ = self.teardown_session(); }
                else if matches!(outcome, SwitchOutcome::ColdStart { .. }) { self.switcher.stop_all(); let _ = NetStateJournal::remove(dir); }
                return Err(format!("failed to enable system proxy {proxy_addr}: {e}"));
            }
            self.system_proxy_addr = Some(proxy_addr.clone());
            self.telemetry.set_proxy_active(true);
        }

        if was_tun { self.tun_gateway.stop(None); }
        if (was_tun && self.ks.is_armed()) || self.ks.is_lockdown() { self.ks_disarm_to_standby()?; }
        self.write_proxy_journal(dir, profile, 0);
        Ok((format!("{}, proxy {proxy_addr}", fmt_switch_outcome(&outcome)), false))
    }

    fn load_settings_and_rules(&self, dir: &Path) -> (AppSettings, AppSettingsV2, Vec<RouteRule>) {
        let (settings, v2) = ProfileStore::open(dir.join("profiles.wal"))
            .map(|s| (s.settings().clone(), s.settings_v2_or_default()))
            .unwrap_or_else(|_| (self.profiles.settings().clone(), self.profiles.settings_v2_or_default()));
        let rwal = dir.join("routes.wal");
        let rules = if rwal.exists() { RouteRuleStore::open(&rwal).map(|s| s.list_rules()).unwrap_or_default() } else { Vec::new() };
        (settings, v2, rules)
    }

    pub(super) fn write_proxy_journal(&self, dir: &Path, profile: &ServerProfile, extra_flags: u32) {
        let _ = self.write_proxy_journal_for(dir, &profile.host, profile.port, extra_flags);
    }

    pub(super) fn write_proxy_journal_for(&self, dir: &Path, host: &str, port: u16, extra_flags: u32) -> Result<(), String> {
        let orig = self.proxy_guard.original_snapshot().cloned().or_else(|| self.proxy_guard.query_current().ok());
        let journal = NetStateJournal {
            flags: FLAG_PROXY_MUTATED | extra_flags, owner_pid: std::process::id(),
            boot_epoch_secs: current_boot_epoch_secs(), tun_ifname: String::new(),
            server_ip: host.to_owned(), server_port: port,
            orig_proxy_enabled: orig.as_ref().is_some_and(|s| s.is_proxy_enabled()),
            orig_proxy_server: orig.as_ref().and_then(|s| s.server.clone()).unwrap_or_default(),
            orig_proxy_bypass: orig.as_ref().and_then(|s| s.bypass.clone()).unwrap_or_default(),
        };
        journal.save_atomic(dir).map(|_| ()).map_err(|e| e.to_string())
    }
}

pub(super) fn build_base_hints(settings: &AppSettings, v2: &AppSettingsV2) -> XrayRuntimeHints {
    XrayRuntimeHints {
        uplink_interface: None, pinned_hosts: Vec::new(),
        routing_preset: v2.routing_preset.clone(), lan_direct: v2.lan_direct,
        provider_routing: v2.provider_routing,
        dpi_fragment: settings.dpi_bypass.then(|| (v2.dpi_frag_packets.clone(), v2.dpi_frag_length.clone(), v2.dpi_frag_interval.clone())),
        ipv6: v2.ipv6, log_level: v2.log_level.clone(),
    }
}

pub(super) fn pin_profile_hosts(hints: &mut XrayRuntimeHints, profile: &ServerProfile, ips: &[IpAddr]) {
    let host = profile.host.trim();
    if host.is_empty() || ips.is_empty() || host.parse::<IpAddr>().is_ok()
        || host.eq_ignore_ascii_case("multi-outbound") || host.eq_ignore_ascii_case("xray-json")
        || host.bytes().any(|b| b <= 0x20 || b >= 0x7F || matches!(b, b'"' | b'\\' | b'\''))
    { return; }
    hints.pinned_hosts.push((host.to_owned(), ips.to_vec()));
}

fn stage_dry_run_config(
    dir: &Path, profile: &ServerProfile, settings: &AppSettings, v2: &AppSettingsV2, rules: &[RouteRule], tun_mode: bool,
) -> Result<(String, bool), String> {
    let hints = build_base_hints(settings, v2);
    let xray_json = match generate_xray_config_with_hints(profile, settings, rules, &hints) {
        Ok(json) => json,
        Err(err) => return Ok((format!("dry-run; xray skipped: {err}"), tun_mode)),
    };
    let cfg_path = dir.join("active_xray.json");
    std::fs::write(&cfg_path, xray_json.as_bytes()).map_err(|e| format!("failed to write {}: {e}", cfg_path.display()))?;
    Ok(("config written (dry-run)".to_string(), tun_mode))
}
