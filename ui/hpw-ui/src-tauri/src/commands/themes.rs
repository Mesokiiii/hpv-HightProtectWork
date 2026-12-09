//! Sandboxed theme activation, bundle installation, and removal commands.

use new_hpw::ipc::commands::IpcCommand;
use new_hpw::protocol::decode_base64_flexible;
use tauri::State;

use crate::commands::dto::{ThemeAssetInput, ThemeSwitchResult};
use crate::state::AppBackendState;
use crate::theme_proto::stylesheet_url_for_theme;

/// Switches the active sandboxed theme (empty string resets to `"default"`).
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
    let _ = state.ipc.send(&IpcCommand::SetActiveTheme {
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

/// Sanitizes and installs a theme CSS and asset bundle through `ThemeStore`.
#[tauri::command]
pub fn install_theme_bundle(
    state: State<'_, AppBackendState>,
    theme_id: String,
    css: String,
    assets: Option<Vec<ThemeAssetInput>>,
) -> Result<ThemeSwitchResult, String> {
    let decoded_assets: Vec<(String, Vec<u8>)> = match assets {
        Some(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let bytes = decode_base64_flexible(&item.data_base64)
                    .map_err(|e| format!("invalid base64 for asset '{}': {e}", item.path))?;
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
    let _ = state.ipc.send(&IpcCommand::SetActiveTheme {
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
