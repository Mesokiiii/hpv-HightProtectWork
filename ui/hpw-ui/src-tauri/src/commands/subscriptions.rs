//! Subscription listing, import (with offline fallback), refresh (opt-in HWID), and delete.

use std::path::Path;

use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::storage::ProfileStore;
use tauri::State;

#[path = "subscriptions_util.rs"]
mod util;

use crate::commands::dto::{ActionResultDto, SubscriptionDto};
use crate::ipc_client::DaemonClient;
use crate::state::AppBackendState;
use util::{
    compute_opt_in_hwid, import_local, overlay_local_partner_fields, read_local_subscriptions,
    validate_clean, validate_opt_hwid, validate_subscription_url, MAX_TAG_BYTES,
};

/// Lists all stored subscriptions with raw URLs/tokens strictly redacted.
#[tauri::command]
pub fn list_subscriptions(state: State<'_, AppBackendState>) -> Result<Vec<SubscriptionDto>, String> {
    match state.ipc.send(&IpcCommand::ListSubscriptions) {
        Ok(IpcResponse::Subscriptions(list)) => {
            let mut out: Vec<_> = list.into_iter().map(SubscriptionDto::from_redacted).collect();
            overlay_local_partner_fields(&state.data_dir, &mut out);
            Ok(out)
        }
        Ok(IpcResponse::Error { message, .. }) => Err(message),
        Ok(other) => Err(format!("Неожиданный ответ службы для подписок: {other:?}")),
        Err(_) => Ok(read_local_subscriptions(&state.data_dir)),
    }
}

/// Imports or refreshes a subscription via `hpwd` IPC v2, with local `DaemonController` fallback.
#[tauri::command]
pub async fn import_subscription(
    url: String, hwid: Option<String>, state: State<'_, AppBackendState>,
) -> Result<ActionResultDto, String> {
    let (clean_url, clean_hwid) = (validate_subscription_url(&url)?, validate_opt_hwid(hwid)?);
    let (ipc, data_dir) = (state.ipc.clone(), state.data_dir.clone());
    tauri::async_runtime::spawn_blocking(move || dispatch_import_parts(&ipc, &data_dir, clean_url, clean_hwid))
        .await.map_err(|e| format!("Ошибка импорта подписки: {e}"))?
}

/// Removes a subscription by `tag`, purges its profiles, and fails if live connected `hpwd` cannot sync.
#[tauri::command]
pub fn delete_subscription(tag: String, state: State<'_, AppBackendState>) -> Result<ActionResultDto, String> {
    let tag = validate_clean(&tag, MAX_TAG_BYTES, "тег подписки")?;
    let wal = state.data_dir.join("profiles.wal");
    if !wal.exists() { return Err(format!("Подписка «{tag}» не найдена")); }
    let (sub_rm, doomed, removed) = {
        let mut store = ProfileStore::open(&wal).map_err(|e| format!("Ошибка хранилища профилей: {e}"))?;
        let sub_rm = store.remove_subscription(tag).map_err(|e| format!("Не удалось удалить подписку: {e}"))?;
        let doomed: Vec<String> = store.list_profiles().into_iter()
            .filter(|p| p.get_extra("sub_tag") == Some(tag)).map(|p| p.id.clone()).collect();
        let removed = doomed.iter().filter(|id| store.remove_profile(id).unwrap_or(false)).count();
        (sub_rm, doomed, removed)
    };
    if !sub_rm && removed == 0 { return Err(format!("Подписка «{tag}» не найдена")); }
    if state.ipc.is_daemon_online() {
        sync_daemon_after_sub_delete(&state.ipc, sub_rm, doomed)?;
    }
    Ok(ActionResultDto { ok: true, message: format!("Подписка «{tag}» удалена (профилей удалено: {removed})") })
}

/// Refreshes a stored subscription by `tag` (URL never leaves Rust; HWID strictly opt-in).
#[tauri::command]
pub async fn refresh_subscription(
    tag: String, allow_hwid: bool, state: State<'_, AppBackendState>,
) -> Result<ActionResultDto, String> {
    let tag_owned = validate_clean(&tag, MAX_TAG_BYTES, "тег подписки")?.to_owned();
    let (data_dir, ipc) = (state.data_dir.clone(), state.ipc.clone());
    tauri::async_runtime::spawn_blocking(move || {
        let store = ProfileStore::open(data_dir.join("profiles.wal"))
            .map_err(|e| format!("Ошибка хранилища профилей: {e}"))?;
        let url = store.get_subscription(&tag_owned).map(|e| e.url.clone())
            .ok_or_else(|| format!("Подписка «{tag_owned}» не найдена"))?;
        drop(store);
        let opt_hwid = allow_hwid.then(|| compute_opt_in_hwid(&data_dir, &tag_owned));
        dispatch_import_parts(&ipc, &data_dir, url, opt_hwid)
    }).await.map_err(|e| format!("Ошибка обновления подписки: {e}"))?
}

fn dispatch_import_parts(
    ipc: &DaemonClient, data_dir: &Path, url: String, hwid: Option<String>,
) -> Result<ActionResultDto, String> {
    match ipc.send(&IpcCommand::ImportSub { url: url.clone(), hwid: hwid.clone() }) {
        Ok(IpcResponse::Ok { message }) => Ok(ActionResultDto { ok: true, message }),
        Ok(IpcResponse::Error { message, .. }) => Err(message),
        Ok(other) => Err(format!("Неожиданный ответ службы для подписки: {other:?}")),
        Err(_) => import_local(data_dir, &url, hwid),
    }
}

fn sync_daemon_after_sub_delete(ipc: &DaemonClient, sub_rm: bool, doomed: Vec<String>) -> Result<(), String> {
    let connected = match ipc.send_once_no_spawn(&IpcCommand::Status)? {
        IpcResponse::Status { connected, .. } => connected,
        IpcResponse::Error { message, .. } => return Err(format!("Не удалось проверить статус службы: {message}")),
        other => return Err(format!("Неожиданный ответ статуса службы: {other:?}")),
    };
    for profile_id in doomed {
        match ipc.send_once_no_spawn(&IpcCommand::DeleteProfile { profile_id }) {
            Ok(IpcResponse::Ok { .. }) => {}
            Ok(IpcResponse::Error { message, .. }) if connected => {
                return Err(format!("Подписка удалена локально, но не синхронизирована со службой: {message}"));
            }
            Ok(other) if connected => {
                return Err(format!("Неожиданный ответ при синхронизации удаления: {other:?}"));
            }
            Err(e) if connected => {
                return Err(format!("Не удалось синхронизировать удаление с активной службой: {e}"));
            }
            _ => {}
        }
    }
    if sub_rm && !connected {
        let _ = ipc.send_once_no_spawn(&IpcCommand::Shutdown);
    }
    Ok(())
}
