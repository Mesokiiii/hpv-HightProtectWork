//! Persistent UI settings, core `AppSettings` sync, OS autostart, and `routes.wal` CRUD.

use std::path::Path;

use new_hpw::ipc::commands::IpcCommand;
use new_hpw::routing::RouteAction;
use new_hpw::storage::store::route_codec::validate_route_rule;
use new_hpw::storage::{ProfileStore, RouteMatchKind, RouteRule, RouteRuleStore};
use tauri::State;

use crate::commands::dto::{ActionResult, RouteRuleDto, UiSettingsDto};
use crate::state::AppBackendState;

const UI_SETTINGS_FILE: &str = "ui_settings.json";
const MAX_ROUTE_RULES: usize = 2048;

/// Reads `ui_settings.json` (fallback defaults) and overlays live `profiles.wal` settings.
#[tauri::command]
pub fn get_settings(state: State<'_, AppBackendState>) -> Result<UiSettingsDto, String> {
    let mut dto = std::fs::read_to_string(state.data_dir.join(UI_SETTINGS_FILE)).ok()
        .and_then(|raw| serde_json::from_str::<UiSettingsDto>(&raw).ok())
        .unwrap_or_default();
    let wal = state.data_dir.join("profiles.wal");
    if wal.exists() {
        if let Ok(store) = ProfileStore::open(&wal) { dto.overlay_app_settings(store.settings()); }
    }
    Ok(dto)
}

/// Validates and persists UI settings, syncs `ProfileStore`, and updates OS autostart.
#[tauri::command]
pub fn save_settings(settings: UiSettingsDto, state: State<'_, AppBackendState>) -> Result<UiSettingsDto, String> {
    settings.validate()?;
    persist_settings(&state.data_dir, &settings)?;
    apply_os_autostart(settings.autostart);
    Ok(settings)
}

/// Resets `ui_settings.json` and `ProfileStore` settings to defaults without wiping profiles.
#[tauri::command]
pub fn reset_settings(state: State<'_, AppBackendState>) -> Result<UiSettingsDto, String> {
    let defaults = UiSettingsDto::default();
    persist_settings(&state.data_dir, &defaults)?;
    apply_os_autostart(false);
    let _ = state.ipc.send_once_no_spawn(&IpcCommand::SetKillSwitch { enabled: defaults.kill_switch });
    Ok(defaults)
}

/// Lists all persisted custom routing rules from `data_dir/routes.wal`.
#[tauri::command]
pub fn list_route_rules(state: State<'_, AppBackendState>) -> Result<Vec<RouteRuleDto>, String> {
    let wal = state.data_dir.join("routes.wal");
    if !wal.exists() { return Ok(Vec::new()); }
    let store = RouteRuleStore::open(&wal).map_err(|e| format!("routes.wal error: {e}"))?;
    Ok(store.list_rules().iter().map(rule_to_dto).collect())
}

/// Replaces all custom routing rules in `data_dir/routes.wal` with atomic validation.
#[tauri::command]
pub fn save_route_rules(rules: Vec<RouteRuleDto>, state: State<'_, AppBackendState>) -> Result<ActionResult, String> {
    if rules.len() > MAX_ROUTE_RULES { return Err(format!("too many routing rules (max {MAX_ROUTE_RULES})")); }
    let mut parsed = Vec::with_capacity(rules.len());
    for (i, dto) in rules.iter().enumerate() {
        let item = dto_to_rule(dto).map_err(|e| format!("rule #{}: {e}", i + 1))?;
        validate_route_rule(item.0, &item.1).map_err(|e| format!("rule #{}: {e}", i + 1))?;
        parsed.push(item);
    }
    std::fs::create_dir_all(&state.data_dir).map_err(|e| format!("data dir error: {e}"))?;
    let mut store = RouteRuleStore::open(state.data_dir.join("routes.wal"))
        .map_err(|e| format!("routes.wal open failed: {e}"))?;
    store.clear().map_err(|e| format!("routes.wal clear failed: {e}"))?;
    for (k, pat, act) in &parsed { store.add_rule(*k, pat, *act).map_err(|e| format!("add rule failed: {e}"))?; }
    let _ = store.compact();
    Ok(ActionResult { ok: true, message: format!("Сохранено правил маршрутизации: {}", parsed.len()) })
}

fn persist_settings(data_dir: &Path, dto: &UiSettingsDto) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| format!("data dir error: {e}"))?;
    let json = serde_json::to_string_pretty(dto).map_err(|e| format!("serialize error: {e}"))?;
    std::fs::write(data_dir.join(UI_SETTINGS_FILE), json.as_bytes()).map_err(|e| format!("write failed: {e}"))?;
    let mut store = ProfileStore::open(data_dir.join("profiles.wal")).map_err(|e| format!("WAL open: {e}"))?;
    store.save_settings(dto.to_app_settings()).map_err(|e| format!("WAL settings error: {e}"))
}

fn rule_to_dto(r: &RouteRule) -> RouteRuleDto {
    let (kind, match_expr) = match r.match_kind {
        RouteMatchKind::DomainExact => ("domain", format!("full:{}", r.pattern)),
        RouteMatchKind::DomainSuffix => ("domain", r.pattern.clone()),
        RouteMatchKind::DomainKeyword => ("domain", format!("keyword:{}", r.pattern)),
        RouteMatchKind::CidrV4 | RouteMatchKind::CidrV6 => ("ip", r.pattern.clone()),
        RouteMatchKind::Process => ("app", r.pattern.clone()),
    };
    let action = match r.action { RouteAction::Proxy => "vpn", RouteAction::Direct => "direct", RouteAction::Block => "block" };
    RouteRuleDto { match_expr, kind: kind.into(), action: action.into() }
}

fn dto_to_rule(dto: &RouteRuleDto) -> Result<(RouteMatchKind, String, RouteAction), String> {
    let raw = dto.match_expr.trim();
    if raw.is_empty() { return Err("match expression cannot be empty".into()); }
    let action = match dto.action.trim().to_ascii_lowercase().as_str() {
        "vpn" | "proxy" => RouteAction::Proxy,
        "direct" => RouteAction::Direct,
        "block" => RouteAction::Block,
        other => return Err(format!("invalid action '{other}'")),
    };
    let (kind, pat) = match dto.kind.trim().to_ascii_lowercase().as_str() {
        "domain" => if let Some(r) = raw.strip_prefix("full:") { (RouteMatchKind::DomainExact, r.trim().into()) }
            else if let Some(r) = raw.strip_prefix("keyword:") { (RouteMatchKind::DomainKeyword, r.trim().into()) }
            else { (RouteMatchKind::DomainSuffix, raw.strip_prefix("domain:").unwrap_or(raw).trim().into()) },
        "ip" if raw.contains(':') => (RouteMatchKind::CidrV6, if raw.contains('/') { raw.into() } else { format!("{raw}/128") }),
        "ip" => (RouteMatchKind::CidrV4, if raw.contains('/') { raw.into() } else { format!("{raw}/32") }),
        "app" => (RouteMatchKind::Process, raw.into()),
        other => return Err(format!("invalid kind '{other}'")),
    };
    Ok((kind, pat, action))
}

#[cfg(windows)]
fn apply_os_autostart(enabled: bool) {
    use std::os::windows::process::CommandExt;
    const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let mut cmd = std::process::Command::new("reg.exe");
    cmd.creation_flags(0x0800_0000);
    if enabled {
        if let Ok(exe) = std::env::current_exe() {
            let val = format!("\"{}\"", exe.display());
            let _ = cmd.args(["add", RUN_KEY, "/v", "new_hpw", "/t", "REG_SZ", "/d", &val, "/f"]).status();
        }
    } else { let _ = cmd.args(["delete", RUN_KEY, "/v", "new_hpw", "/f"]).status(); }
}

#[cfg(target_os = "linux")]
fn apply_os_autostart(enabled: bool) {
    let Ok(home) = std::env::var("HOME") else { return };
    let dir = std::path::PathBuf::from(home).join(".config/autostart");
    let file = dir.join("new_hpw.desktop");
    if enabled {
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(&file, format!("[Desktop Entry]\nType=Application\nName=new_hpw\nExec=\"{}\"\n", exe.display()));
        }
    } else { let _ = std::fs::remove_file(&file); }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn apply_os_autostart(_enabled: bool) {}
