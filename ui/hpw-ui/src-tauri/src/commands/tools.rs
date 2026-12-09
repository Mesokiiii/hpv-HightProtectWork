//! Real TCP ping prober, Xray config export, resilience diagnostics, logs, URL launcher, clear data.

use new_hpw::app::{daemon::secret_redact::build_zero_secret_diagnostic, theme::BUILTIN_THEMES};
use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::os::net::resilience::{heal_network_state, read_dual_clock, SleepDetector};
use new_hpw::protocol::partner::PolicyFlags;
use new_hpw::storage::{config_gen::generate_xray_config_with_loglevel, ProfileStore, RouteRuleStore};
use tauri::State;

use crate::commands::{dto::{ActionResult, ExportConfigDto, PingResultDto}, ping_probe::probe_profiles_real_delay};
use crate::state::AppBackendState;

const MAX_URL_BYTES: usize = 512;
const MAX_LOG_TAIL_BYTES: usize = 16_384;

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

/// Generates a sanitized Xray JSON config for `profile_id` using current settings & route rules.
#[tauri::command]
pub fn export_profile_config(
    profile_id: String, loglevel: Option<String>, state: State<'_, AppBackendState>,
) -> Result<ExportConfigDto, String> {
    let id = profile_id.trim();
    if id.is_empty() { return Err("profileId cannot be empty".into()); }
    let store = ProfileStore::open(state.data_dir.join("profiles.wal")).map_err(|e| format!("WAL error: {e}"))?;
    let profile = store.find_by_tag(id).ok_or_else(|| format!("profile '{id}' not found"))?;
    let owner_sub = profile.get_extra("sub_tag").and_then(|t| store.get_subscription(t))
        .or_else(|| profile.get_extra("sub_id").and_then(|sid| store.list_subscriptions().into_iter().find(|s| s.meta.stable_sub_id.as_deref() == Some(sid))));
    if owner_sub.is_some_and(|s| (s.meta.policy_flags & (PolicyFlags::DISABLE_CONFIG_EXPORT | PolicyFlags::HIDE_ENDPOINTS)) != 0) {
        return Err("Экспорт конфига отключён настройками подписки".to_owned());
    }
    let rwal = state.data_dir.join("routes.wal");
    let rules = if rwal.exists() { RouteRuleStore::open(&rwal).map(|s| s.list_rules()).unwrap_or_default() } else { Vec::new() };
    let lvl = loglevel.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("warning");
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

/// Strictly validates external `https://` or `tg://` URLs (zero shell metacharacters).
pub fn validate_external_url(raw: &str) -> Result<&str, String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > MAX_URL_BYTES { return Err(format!("URL length must be 1..={MAX_URL_BYTES} bytes")); }
    let rest = t.strip_prefix("https://").or_else(|| t.strip_prefix("tg://"))
        .ok_or_else(|| "only https:// and tg:// URLs are permitted".to_owned())?;
    if rest.is_empty() { return Err("URL target cannot be empty".into()); }
    if t.bytes().any(|b| !(0x21..=0x7E).contains(&b) || b"&|;`$<>\"'\\".contains(&b)) {
        return Err("URL contains forbidden whitespace or shell character".into());
    }
    Ok(t)
}

/// Opens a strictly validated `https://` or `tg://` URL via the OS handler without a shell.
#[tauri::command]
pub fn open_external_url(url: String) -> Result<ActionResult, String> {
    let clean = validate_external_url(&url)?;
    spawn_os_target(clean, false)?;
    Ok(ActionResult { ok: true, message: "Открыто".into() })
}

/// Opens the local `logs` directory in the OS file explorer.
#[tauri::command]
pub fn open_logs_dir(state: State<'_, AppBackendState>) -> Result<ActionResult, String> {
    let dir = state.data_dir.join("logs");
    std::fs::create_dir_all(&dir).map_err(|e| format!("Ошибка каталога журнала: {e}"))?;
    spawn_os_target(&dir.to_string_lossy(), true)?;
    Ok(ActionResult { ok: true, message: "Открыто".into() })
}

/// Reads recent tail bytes from local daemon/core log files under `data_dir`.
#[tauri::command]
pub fn read_recent_logs(state: State<'_, AppBackendState>) -> Result<String, String> {
    let mut out = String::new();
    for dir in [state.data_dir.join("logs"), state.data_dir.clone()] {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for p in rd.flatten().map(|e| e.path()).filter(|p| p.extension().and_then(|e| e.to_str()) == Some("log") && p.is_file()) {
            let Ok(bytes) = std::fs::read(&p) else { continue };
            let tail = &bytes[bytes.len().saturating_sub(MAX_LOG_TAIL_BYTES)..];
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("app.log");
            out.push_str(&format!("=== {name} ===\n{}", String::from_utf8_lossy(tail)));
            if !out.ends_with('\n') { out.push('\n'); }
        }
    }
    Ok(if out.is_empty() { "Журнал пока пуст".into() } else { out })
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

/// Disconnects active VPN, stops daemon (best-effort), and wipes local WALs, settings, and user themes.
#[tauri::command]
pub fn clear_all_data(state: State<'_, AppBackendState>) -> Result<ActionResult, String> {
    let _ = state.ipc.send_once_no_spawn(&IpcCommand::Disconnect);
    let _ = state.ipc.send_once_no_spawn(&IpcCommand::Shutdown);
    std::thread::sleep(std::time::Duration::from_millis(200));
    for f in ["profiles.wal", "routes.wal", "ui_settings.json", "active_xray.json"] { let _ = std::fs::remove_file(state.data_dir.join(f)); }
    for id in state.theme_store.list_themes() { if !BUILTIN_THEMES.contains(&id.as_str()) { let _ = state.theme_store.remove_theme(&id); } }
    let _ = state.theme_store.set_active_theme("default");
    Ok(ActionResult { ok: true, message: "Все данные очищены".into() })
}

fn spawn_os_target(target: &str, is_dir: bool) -> Result<(), String> {
    #[cfg(windows)]
    { let mut c = if is_dir { std::process::Command::new("explorer.exe") } else { let mut x = std::process::Command::new("rundll32.exe"); x.arg("url.dll,FileProtocolHandler"); x }; c.arg(target).spawn().map_err(|e| format!("launch failed: {e}"))?; Ok(()) }
    #[cfg(target_os = "linux")]
    { let _ = is_dir; std::process::Command::new("xdg-open").arg(target).spawn().map_err(|e| format!("launch failed: {e}"))?; Ok(()) }
    #[cfg(not(any(windows, target_os = "linux")))]
    { let _ = (target, is_dir); Err("unsupported OS".into()) }
}
