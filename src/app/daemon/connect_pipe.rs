//! Daemon connection lifecycle coordinating Xray switching, TUN, and system proxy.

use std::path::Path;

use super::ab_switch::SwitchOutcome;
use super::connect_tun::fmt_switch_outcome;
use crate::app::daemon::controller::DaemonController;
use crate::app::ui::dashboard::ConnectionPhase;
use crate::ipc::commands::IpcResponse;
use crate::os::net::resilience::journal::{FLAG_PROXY_MUTATED, FLAG_ROUTES_MUTATED, FLAG_TUN_ACTIVE};
use crate::os::net::resilience::{current_boot_epoch_secs, NetStateJournal};
use crate::protocol::{ProxyKind, ServerProfile};
use crate::storage::config_gen::generate_xray_config;
use crate::storage::{AppSettings, ProfileStore, RouteRule, RouteRuleStore};

impl DaemonController {
    /// Connects or seamlessly switches to `profile_id` without tearing down an active session first.
    pub(super) fn connect_profile(&mut self, profile_id: String, tun_mode: bool) -> IpcResponse {
        let was_connected = self.telemetry.phase() == ConnectionPhase::Connected;
        let Some(profile) = self.profiles.find_by_tag(&profile_id).cloned() else {
            if self.dry_run { return self.finish_connect(profile_id, tun_mode, "dry-run"); }
            return IpcResponse::Error { code: 404, message: format!("profile '{profile_id}' not found") };
        };

        let (detail, effective_tun) = match self.stage_and_start_core(&profile, tun_mode) {
            Ok(res) => res,
            Err(err) => {
                if was_connected && (self.switcher.is_active() || self.tun_gateway.is_active()) {
                    let msg = if err.starts_with("TUN_NEEDS_ADMIN") || err.starts_with("TUN_NO_WINTUN") {
                        err
                    } else {
                        format!("Не удалось переключиться (текущее подключение сохранено): {err}")
                    };
                    return IpcResponse::Error { code: 500, message: msg };
                }
                self.teardown_session();
                return IpcResponse::Error { code: 500, message: err };
            }
        };
        self.finish_connect(profile.id, effective_tun, &detail)
    }

    fn finish_connect(&mut self, id: String, tun_mode: bool, detail: &str) -> IpcResponse {
        self.active_profile = Some(id.clone());
        self.tun_mode = tun_mode;
        let ep = self.telemetry.bump_epoch();
        self.telemetry.set_phase(ConnectionPhase::Connected);
        self.last_message = format!("Connected to {id} (epoch {ep}, {detail})");
        IpcResponse::Ok { message: self.last_message.clone() }
    }

    fn stage_and_start_core(
        &mut self, profile: &ServerProfile, tun_mode: bool,
    ) -> Result<(String, bool), String> {
        if matches!(profile.kind, ProxyKind::PqNative | ProxyKind::WireGuard | ProxyKind::Hysteria2) {
            return Ok(("native engine".to_string(), tun_mode));
        }
        let Some(dir) = self.data_dir.clone() else {
            return Ok(("in-memory profile".to_string(), tun_mode));
        };
        let (settings, rules) = self.load_settings_and_rules(&dir);
        if self.dry_run { return stage_dry_run_config(&dir, profile, &settings, &rules, tun_mode); }
        if tun_mode { return self.stage_tun_connect(&dir, profile, &settings, &rules); }
        self.stage_proxy_connect(&dir, profile, &settings, &rules)
    }

    fn stage_proxy_connect(
        &mut self, dir: &Path, profile: &ServerProfile, settings: &AppSettings, rules: &[RouteRule],
    ) -> Result<(String, bool), String> {
        let was_tun = self.tun_gateway.is_active();
        let outcome = self.switcher.switch_or_start(dir, profile, settings, rules)?;
        let proxy_addr = format!("127.0.0.1:{}", settings.http_port);
        let need_proxy = !self.proxy_guard.is_active()
            || self.system_proxy_addr.as_deref() != Some(proxy_addr.as_str());

        if need_proxy {
            let extra = if was_tun { FLAG_ROUTES_MUTATED | FLAG_TUN_ACTIVE } else { 0 };
            self.write_proxy_journal(dir, profile, extra);
            if let Err(e) = self.proxy_guard.enable_http_proxy(&proxy_addr, "") {
                if was_tun {
                    self.teardown_session();
                } else if matches!(outcome, SwitchOutcome::ColdStart { .. }) {
                    self.switcher.stop_all();
                    let _ = NetStateJournal::remove(dir);
                }
                return Err(format!("failed to enable system proxy {proxy_addr}: {e}"));
            }
            self.system_proxy_addr = Some(proxy_addr.clone());
            self.telemetry.set_proxy_active(true);
        }

        // Stop TUN only after the system proxy is active.
        if was_tun { self.tun_gateway.stop(None); }
        self.write_proxy_journal(dir, profile, 0);
        Ok((format!("{}, proxy {proxy_addr}", fmt_switch_outcome(&outcome)), false))
    }

    /// Reloads persisted settings & custom routing rules in case UI updated WAL files directly.
    fn load_settings_and_rules(&self, dir: &Path) -> (AppSettings, Vec<RouteRule>) {
        let settings = ProfileStore::open(dir.join("profiles.wal"))
            .map(|s| s.settings().clone())
            .unwrap_or_else(|_| self.profiles.settings().clone());
        let rwal = dir.join("routes.wal");
        let rules = if rwal.exists() {
            RouteRuleStore::open(&rwal).map(|s| s.list_rules()).unwrap_or_default()
        } else { Vec::new() };
        (settings, rules)
    }

    pub(super) fn write_proxy_journal(&self, dir: &Path, profile: &ServerProfile, extra_flags: u32) {
        let orig = self.proxy_guard.original_snapshot().cloned()
            .or_else(|| self.proxy_guard.query_current().ok());
        let journal = NetStateJournal {
            flags: FLAG_PROXY_MUTATED | extra_flags,
            owner_pid: std::process::id(),
            boot_epoch_secs: current_boot_epoch_secs(),
            tun_ifname: String::new(),
            server_ip: profile.host.clone(),
            server_port: profile.port,
            orig_proxy_enabled: orig.as_ref().is_some_and(|s| s.is_proxy_enabled()),
            orig_proxy_server: orig.as_ref().and_then(|s| s.server.clone()).unwrap_or_default(),
            orig_proxy_bypass: orig.as_ref().and_then(|s| s.bypass.clone()).unwrap_or_default(),
        };
        let _ = journal.save_atomic(dir);
    }
}

fn stage_dry_run_config(
    dir: &Path, profile: &ServerProfile, settings: &AppSettings, rules: &[RouteRule], tun_mode: bool,
) -> Result<(String, bool), String> {
    let xray_json = match generate_xray_config(profile, settings, rules) {
        Ok(json) => json,
        Err(err) => return Ok((format!("dry-run; xray skipped: {err}"), tun_mode)),
    };
    let cfg_path = dir.join("active_xray.json");
    std::fs::write(&cfg_path, xray_json.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", cfg_path.display()))?;
    Ok(("config written (dry-run)".to_string(), tun_mode))
}
