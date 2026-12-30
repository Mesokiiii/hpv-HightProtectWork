//! Persistent UI settings, core `AppSettings` + `AppSettingsV2` sync, OS autostart, and `routes.wal` CRUD.

use std::path::Path;

use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::storage::ProfileStore;
use tauri::State;

use crate::commands::dto::{ActionResult, RouteRuleDto, UiSettingsDto};
use crate::state::AppBackendState;

#[path = "settings_routes.rs"]
pub(crate) mod settings_routes;

use settings_routes::{apply_os_autostart, load_route_rules, persist_route_rules};

const UI_SETTINGS_FILE: &str = "ui_settings.json";

/// Reads `ui_settings.json` (fallback defaults) and overlays live `profiles.wal` V1 + V2 settings.
#[tauri::command]
pub fn get_settings(state: State<'_, AppBackendState>) -> Result<UiSettingsDto, String> {
    let mut dto = std::fs::read_to_string(state.data_dir.join(UI_SETTINGS_FILE))
        .ok()
        .and_then(|raw| serde_json::from_str::<UiSettingsDto>(&raw).ok())
        .unwrap_or_default();
    if dto.normalize_language().is_err() {
        dto.language = "ru".to_owned();
    }
    let wal = state.data_dir.join("profiles.wal");
    if wal.exists() {
        if let Ok(store) = ProfileStore::open(&wal) {
            dto.overlay_app_settings(store.settings());
            if let Some(v2) = store.settings_v2().filter(|v| v.v2_persisted) {
                dto.merge_from_store_v2(v2);
            }
        }
    }
    Ok(dto)
}

/// Validates, normalizes language, persists UI settings, syncs `ProfileStore`, and updates autostart.
#[tauri::command]
pub fn save_settings(
    mut settings: UiSettingsDto,
    state: State<'_, AppBackendState>,
) -> Result<UiSettingsDto, String> {
    settings.normalize_language()?;
    settings.validate()?;
    persist_settings(&state.data_dir, &settings)?;
    apply_os_autostart(settings.autostart);
    Ok(settings)
}

/// Resets `ui_settings.json` and `ProfileStore` settings (V1 + V2) and propagates kill-switch errors.
#[tauri::command]
pub fn reset_settings(state: State<'_, AppBackendState>) -> Result<UiSettingsDto, String> {
    let defaults = UiSettingsDto::default();
    persist_settings(&state.data_dir, &defaults)?;
    apply_os_autostart(false);
    if state.ipc.is_daemon_online() {
        match state.ipc.send_once_no_spawn(&IpcCommand::SetKillSwitch { enabled: false })? {
            IpcResponse::Ok { .. } => {}
            IpcResponse::Error { code, message } => {
                return Err(format!("Не удалось сбросить kill switch ({code}): {message}"));
            }
            other => {
                return Err(format!("Неожиданный ответ службы при сбросе kill switch: {other:?}"));
            }
        }
    }
    Ok(defaults)
}

/// Lists all persisted custom routing rules from `data_dir/routes.wal`.
#[tauri::command]
pub fn list_route_rules(state: State<'_, AppBackendState>) -> Result<Vec<RouteRuleDto>, String> {
    load_route_rules(&state.data_dir)
}

/// Atomically replaces all custom routing rules in `data_dir/routes.wal` via temp WAL + rename.
#[tauri::command]
pub fn save_route_rules(
    rules: Vec<RouteRuleDto>,
    state: State<'_, AppBackendState>,
) -> Result<ActionResult, String> {
    let count = persist_route_rules(&state.data_dir, &rules)?;
    Ok(ActionResult {
        ok: true,
        message: format!("Сохранено правил маршрутизации: {count}"),
    })
}

fn persist_settings(data_dir: &Path, dto: &UiSettingsDto) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| format!("data dir error: {e}"))?;
    let json = serde_json::to_string_pretty(dto).map_err(|e| format!("serialize error: {e}"))?;
    std::fs::write(data_dir.join(UI_SETTINGS_FILE), json.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut store =
        ProfileStore::open(data_dir.join("profiles.wal")).map_err(|e| format!("WAL open: {e}"))?;
    store.save_settings(dto.to_app_settings()).map_err(|e| format!("WAL settings error: {e}"))?;
    store.save_settings_v2(dto.to_app_settings_v2()).map_err(|e| format!("WAL settings_v2 error: {e}"))
}
