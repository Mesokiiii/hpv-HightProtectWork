//! Profile import confirmation, deletion, and pending deep-link queue commands.

use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::protocol::parse_proxy_uri;
use new_hpw::storage::ProfileStore;
use tauri::State;

use crate::commands::dto::{ActionResult, ProfileSummary};
use crate::deep_link::{parse_pending_import, PendingImport};
use crate::state::AppBackendState;

/// Explicitly confirms and imports a validated VPN share URI (never auto-connects).
#[tauri::command]
pub fn confirm_import_uri(
    state: State<'_, AppBackendState>,
    uri: String,
) -> Result<ProfileSummary, String> {
    let pending = parse_pending_import(&uri)?;
    if pending.scheme == "subscription" {
        return confirm_subscription_import(&state, pending);
    }
    let mut parsed = parse_proxy_uri(&pending.raw_uri).map_err(|e| e.to_string())?;
    parsed.finalize_id();
    let summary = ProfileSummary::from_server_profile(&parsed);

    match state
        .ipc
        .send(&IpcCommand::ImportUri { uri: pending.raw_uri.clone() })
    {
        Ok(IpcResponse::Ok { .. }) => {
            parsed.zeroize_secrets();
            state.clear_pending_if_matches(&pending.raw_uri);
            Ok(summary)
        }
        Ok(IpcResponse::Error { code, message }) => {
            parsed.zeroize_secrets();
            Err(format!("daemon rejected import ({code}): {message}"))
        }
        Ok(_) => {
            parsed.zeroize_secrets();
            state.clear_pending_if_matches(&pending.raw_uri);
            Ok(summary)
        }
        Err(_) => {
            std::fs::create_dir_all(&state.data_dir)
                .map_err(|e| format!("failed to prepare data dir: {e}"))?;
            let wal_path = state.data_dir.join("profiles.wal");
            let mut store = ProfileStore::open(&wal_path)
                .map_err(|e| format!("failed to open local WAL: {e}"))?;
            let res = store.upsert_profile(parsed.clone());
            parsed.zeroize_secrets();
            res.map_err(|e| format!("failed to save profile: {e}"))?;
            state.clear_pending_if_matches(&pending.raw_uri);
            Ok(summary)
        }
    }
}

fn confirm_subscription_import(
    state: &AppBackendState,
    pending: PendingImport,
) -> Result<ProfileSummary, String> {
    match state.ipc.send(&IpcCommand::ImportSub {
        url: pending.raw_uri.clone(),
        hwid: None,
    }) {
        Ok(IpcResponse::Error { code, message }) => {
            Err(format!("daemon rejected subscription ({code}): {message}"))
        }
        Ok(_) => {
            state.clear_pending_if_matches(&pending.raw_uri);
            Ok(ProfileSummary {
                id: String::new(),
                name: pending.name,
                scheme: pending.scheme,
                host: pending.host,
                port: pending.port,
                security: pending.security,
                network: "https".to_owned(),
                balancers_count: 0,
                balancer_types: String::new(),
                outbounds_count: 0,
                sub_tag: String::new(),
            })
        }
        Err(_) => Err("Daemon hpwd is offline — start hpwd to import subscriptions".to_owned()),
    }
}

/// Deletes a stored VPN profile via `hpwd` (or local WAL fallback if daemon is offline).
#[tauri::command]
pub fn delete_profile(
    state: State<'_, AppBackendState>,
    profile_id: String,
) -> Result<ActionResult, String> {
    let trimmed = profile_id.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err("invalid profile_id".to_owned());
    }
    match state.ipc.send(&IpcCommand::DeleteProfile {
        profile_id: trimmed.to_owned(),
    }) {
        Ok(IpcResponse::Ok { message }) => Ok(ActionResult { ok: true, message }),
        Ok(IpcResponse::Error { code, message }) => Err(format!("daemon error {code}: {message}")),
        Ok(_) => Ok(ActionResult {
            ok: true,
            message: format!("Deleted profile {trimmed}"),
        }),
        Err(_) => {
            let wal_path = state.data_dir.join("profiles.wal");
            let mut store = ProfileStore::open(&wal_path)
                .map_err(|e| format!("failed to open local WAL: {e}"))?;
            let removed = store
                .remove_profile(trimmed)
                .map_err(|e| format!("failed to delete profile: {e}"))?;
            if removed {
                Ok(ActionResult {
                    ok: true,
                    message: format!("Deleted profile {trimmed} (local WAL)"),
                })
            } else {
                Err(format!("profile '{trimmed}' not found"))
            }
        }
    }
}

/// Atomically retrieves and clears any pending deep-link import queued before JS boot.
#[tauri::command]
pub fn take_pending_import(state: State<'_, AppBackendState>) -> Option<PendingImport> {
    state.take_pending_import()
}
