//! Real URLTest ping prober, Xray export, diagnostics, logs, URL launcher, and wipe command.

use std::io::ErrorKind;
use std::time::{Duration, Instant};

use new_hpw::app::{daemon::secret_redact::build_zero_secret_diagnostic, theme::BUILTIN_THEMES};
use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::os::net::resilience::{heal_network_state, read_dual_clock, SleepDetector};
use new_hpw::protocol::partner::PolicyFlags;
use new_hpw::storage::{config_gen::generate_xray_config_with_loglevel, ProfileStore, RouteRuleStore};
use tauri::State;

#[path = "tools_logs.rs"]
mod tools_logs;

use crate::commands::dto::{ActionResult, ExportConfigDto, PingResultDto};
use crate::commands::ping_probe::{cleanup_stale_probe_configs, probe_profiles_real_delay};
use crate::commands::settings_dto::ALLOWED_LOG_LEVELS;
use crate::state::AppBackendState;

pub use tools_logs::validate_external_url;

/// Runs canonical real-delay (`generate_204`) URLTest probing via a hidden `xray` sidecar.
#[tauri::command]
pub async fn ping_servers(state: State<'_, AppBackendState>) -> Result<Vec<PingResultDto>, String> {
    let data_dir = state.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let wal = data_dir.join("profiles.wal");
        if !wal.exists() { return Ok(Vec::new()); }
        let store = ProfileStore::open(&wal).map_err(|e| format!("profiles.wal error: {e}"))?;
        let profiles: Vec<_> = store.list_profiles().into_iter().cloned().collect();
        Ok(probe_profiles_real_delay(&data_dir, &profiles))
    }).await.map_err(|e| format!("ping worker failed: {e}"))?
}

/// Generates a sanitized Xray JSON config for `profile_id` with strictly validated `loglevel`.
#[tauri::command]
pub fn export_profile_config(
    profile_id: String, loglevel: Option<String>, state: State<'_, AppBackendState>,
) -> Result<ExportConfigDto, String> {
    let id = profile_id.trim();
    if id.is_empty() { return Err("profileId cannot be empty".into()); }
    let lvl = loglevel.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("warning");
    if !ALLOWED_LOG_LEVELS.contains(&lvl) {
        return Err("loglevel must be one of none|error|warning|info|debug".into());
    }
    let store = ProfileStore::open(state.data_dir.join("profiles.wal")).map_err(|e| format!("WAL error: {e}"))?;
    let profile = store.find_by_tag(id).ok_or_else(|| format!("profile '{id}' not found"))?;
    let owner_sub = profile.get_extra("sub_tag").and_then(|t| store.get_subscription(t))
        .or_else(|| profile.get_extra("sub_id").and_then(|sid| store.list_subscriptions().into_iter().find(|s| s.meta.stable_sub_id.as_deref() == Some(sid))));
    if owner_sub.is_some_and(|s| (s.meta.policy_flags & (PolicyFlags::DISABLE_CONFIG_EXPORT | PolicyFlags::HIDE_ENDPOINTS)) != 0) {
        return Err("Экспорт конфига отключён настройками подписки".to_owned());
    }
    let rwal = state.data_dir.join("routes.wal");
    let rules = if rwal.exists() { RouteRuleStore::open(&rwal).map(|s| s.list_rules()).unwrap_or_default() } else { Vec::new() };
    let json = generate_xray_config_with_loglevel(profile, store.settings(), &rules, lvl).map_err(|e| format!("export failed: {e}"))?;
    Ok(ExportConfigDto { profile_name: profile.name.clone(), json })
}

/// Runs dual-clock sleep detector + dry-run OS network journal health check (zero OS mutations).
#[tauri::command]
pub fn run_resilience_check(state: State<'_, AppBackendState>) -> Result<ActionResult, String> {
    let wake = SleepDetector::default().poll();
    let clk = read_dual_clock();
    let report = heal_network_state(&state.data_dir, false, true).map_err(|e| format!("resilience failed: {e}"))?;
    let w = wake.map_or_else(|| "clock_steady".into(), |ev| format!("wake_gap={}ms", ev.sleep_duration_ms));
    let message = format!("Dual-clock: boot={}s awake={}s ({w})\n{}", clk.biased_ns / 1_000_000_000, clk.unbiased_ns / 1_000_000_000, report.format_summary());
    Ok(ActionResult { ok: true, message })
}

/// Opens a strictly validated `https://` or `tg://` URL via the OS handler without a shell.
#[tauri::command]
pub fn open_external_url(url: String) -> Result<ActionResult, String> {
    tools_logs::spawn_os_target(validate_external_url(&url)?, false)?;
    Ok(ActionResult { ok: true, message: "Открыто".into() })
}

/// Opens the local `logs` directory in the OS file explorer.
#[tauri::command]
pub fn open_logs_dir(state: State<'_, AppBackendState>) -> Result<ActionResult, String> {
    let dir = state.data_dir.join("logs");
    std::fs::create_dir_all(&dir).map_err(|e| format!("Ошибка каталога журнала: {e}"))?;
    tools_logs::spawn_os_target(&dir.to_string_lossy(), true)?;
    Ok(ActionResult { ok: true, message: "Открыто".into() })
}

/// Reads recent bounded tails from regular `.log` files under `data_dir`.
#[tauri::command]
pub fn read_recent_logs(state: State<'_, AppBackendState>) -> Result<String, String> {
    Ok(tools_logs::read_recent_logs_bounded(&state.data_dir))
}

/// Builds a redacted support diagnostic report from the live daemon or WAL fallback.
#[tauri::command]
pub fn build_diagnostic_report(state: State<'_, AppBackendState>) -> Result<String, String> {
    let (mut conn, mut tun, mut ks, mut profs, mut subs, mut msg) = (false, false, false, 0, 0, "daemon offline (fallback)");
    let batch = [IpcCommand::Status, IpcCommand::ListProfiles, IpcCommand::ListSubscriptions];
    if let Ok(resps) = state.ipc.send_batch(&batch) {
        msg = "daemon online";
        for r in resps {
            match r {
                IpcResponse::Status { connected, tun_mode, kill_switch, .. } => (conn, tun, ks) = (connected, tun_mode, kill_switch),
                IpcResponse::Profiles(v) => profs = v.len(),
                IpcResponse::Subscriptions(v) => subs = v.len(),
                _ => {}
            }
        }
    } else if let Ok(st) = ProfileStore::open(state.data_dir.join("profiles.wal")) {
        (tun, ks, profs, subs) = (st.settings().tun_mode, st.settings().kill_switch, st.list_profiles().len(), st.list_subscriptions().len());
    }
    Ok(build_zero_secret_diagnostic(env!("CARGO_PKG_VERSION"), conn, tun, ks, profs, subs, msg))
}

/// Disconnects VPN, waits up to 3s for `hpwd` exit, and removes WALs, probe files, and user themes.
#[tauri::command]
pub fn clear_all_data(state: State<'_, AppBackendState>) -> Result<ActionResult, String> {
    let _ = state.ipc.send_once_no_spawn(&IpcCommand::Disconnect);
    let _ = state.ipc.send_once_no_spawn(&IpcCommand::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(3);
    while state.ipc.is_daemon_online() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    state.clear_all_pending();
    cleanup_stale_probe_configs(&state.data_dir)?;
    for f in ["profiles.wal", "routes.wal", "ui_settings.json", "active_xray.json"] {
        match std::fs::remove_file(state.data_dir.join(f)) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Не удалось удалить {f}: {e}")),
        }
    }
    for id in state.theme_store.list_themes() {
        if !BUILTIN_THEMES.contains(&id.as_str()) {
            state.theme_store.remove_theme(&id).map_err(|e| format!("Не удалось удалить тему {id}: {e}"))?;
        }
    }
    state.theme_store.set_active_theme("default").map_err(|e| format!("Не удалось сбросить тему: {e}"))?;
    Ok(ActionResult { ok: true, message: "Все данные очищены".into() })
}
