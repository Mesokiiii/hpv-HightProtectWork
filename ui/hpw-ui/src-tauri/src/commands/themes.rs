//! Sandboxed theme activation, bundle installation, and removal commands.

use new_hpw::app::theme::quota::{
    MAX_ASSETS_PER_THEME, MAX_ASSET_BYTES, MAX_CSS_BYTES, MAX_THEME_TOTAL_BYTES,
};
use new_hpw::ipc::commands::IpcCommand;
use new_hpw::protocol::decode_base64_flexible;
use tauri::State;

use crate::commands::dto::{ThemeAssetInput, ThemeSwitchResult};
use crate::state::AppBackendState;
use crate::theme_proto::stylesheet_url_for_theme;

/// Maximum base64 length matching `MAX_ASSET_BYTES` (allowing whitespace padding headroom).
const MAX_ASSET_B64_BYTES: usize = MAX_ASSET_BYTES.div_ceil(3) * 4 + 4;

/// Switches the active sandboxed theme without auto-spawning `hpwd`.
#[tauri::command]
pub fn set_active_theme(
    state: State<'_, AppBackendState>,
    theme_id: String,
) -> Result<ThemeSwitchResult, String> {
    let target = if theme_id.trim().is_empty() {
        "default".to_owned()
    } else {
        theme_id.trim().to_owned()
    };
    state
        .theme_store
        .set_active_theme(&target)
        .map_err(|e| format!("theme activation failed: {e}"))?;
    let _ = state.ipc.send_once_no_spawn(&IpcCommand::SetActiveTheme {
        theme_id: target.clone(),
    });
    let stylesheet_url = stylesheet_url_for_theme(&target);
    Ok(ThemeSwitchResult {
        ok: true,
        active_theme: target.clone(),
        stylesheet_url,
        themes: state.list_theme_items(),
        message: format!("Theme '{target}' applied"),
    })
}

/// Sanitizes and installs a theme CSS and asset bundle (bounds checked BEFORE base64 decoding).
#[tauri::command]
pub fn install_theme_bundle(
    state: State<'_, AppBackendState>,
    theme_id: String,
    css: String,
    assets: Option<Vec<ThemeAssetInput>>,
) -> Result<ThemeSwitchResult, String> {
    if css.len() > MAX_CSS_BYTES {
        return Err(format!("theme css exceeds {MAX_CSS_BYTES} bytes"));
    }
    let decoded_assets: Vec<(String, Vec<u8>)> = match assets {
        Some(items) => {
            if items.len() > MAX_ASSETS_PER_THEME {
                return Err(format!("theme bundle exceeds {MAX_ASSETS_PER_THEME} assets"));
            }
            let mut running_bytes = css.len();
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let raw_b64 = item.data_base64.trim();
                if raw_b64.len() > MAX_ASSET_B64_BYTES {
                    return Err(format!("asset '{}' base64 exceeds size quota", item.path));
                }
                let est_decoded = (raw_b64.len() / 4).saturating_mul(3);
                if running_bytes.saturating_add(est_decoded) > MAX_THEME_TOTAL_BYTES + 3 {
                    return Err(format!("theme bundle exceeds {MAX_THEME_TOTAL_BYTES} bytes"));
                }
                let bytes = decode_base64_flexible(raw_b64)
                    .map_err(|e| format!("invalid base64 for asset '{}': {e}", item.path))?;
                if bytes.len() > MAX_ASSET_BYTES {
                    return Err(format!("asset '{}' exceeds {MAX_ASSET_BYTES} bytes", item.path));
                }
                running_bytes = running_bytes.saturating_add(bytes.len());
                if running_bytes > MAX_THEME_TOTAL_BYTES {
                    return Err(format!("theme bundle exceeds {MAX_THEME_TOTAL_BYTES} bytes"));
                }
                out.push((item.path, bytes));
            }
            out
        }
        None => Vec::new(),
    };
    let asset_refs: Vec<(&str, &[u8])> = decoded_assets
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();

    let total_bytes = state
        .theme_store
        .install_theme(&theme_id, css.as_bytes(), &asset_refs)
        .map_err(|e| format!("theme sandbox rejected bundle: {e}"))?;
    state
        .theme_store
        .set_active_theme(&theme_id)
        .map_err(|e| format!("theme activation failed: {e}"))?;
    let _ = state.ipc.send_once_no_spawn(&IpcCommand::SetActiveTheme {
        theme_id: theme_id.clone(),
    });

    Ok(ThemeSwitchResult {
        ok: true,
        stylesheet_url: stylesheet_url_for_theme(&theme_id),
        active_theme: theme_id.clone(),
        themes: state.list_theme_items(),
        message: format!("Installed sanitized theme '{theme_id}' ({total_bytes} B)"),
    })
}

/// Removes a non-built-in user theme from the sandboxed theme store.
#[tauri::command]
pub fn delete_theme(
    state: State<'_, AppBackendState>,
    theme_id: String,
) -> Result<ThemeSwitchResult, String> {
    state
        .theme_store
        .remove_theme(&theme_id)
        .map_err(|e| format!("failed to remove theme: {e}"))?;
    let active = state.theme_store.active_theme();
    Ok(ThemeSwitchResult {
        ok: true,
        stylesheet_url: stylesheet_url_for_theme(&active),
        active_theme: active,
        themes: state.list_theme_items(),
        message: format!("Removed theme '{theme_id}'"),
    })
}
