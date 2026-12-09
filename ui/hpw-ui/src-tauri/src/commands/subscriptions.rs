//! Subscription listing, import (with offline fallback), refresh (opt-in HWID), and delete.

use core::fmt::Write as _;
use std::{collections::HashMap, path::Path};

use new_hpw::{
    app::daemon::controller::DaemonController, crypto::hash::blake3::blake3_hash,
    ipc::commands::{IpcCommand, IpcResponse},
    protocol::{sub::{parse_http_url, unwrap_subscription_input_url, DEFAULT_SUB_UA}, SubscriptionRequestOptions},
    storage::ProfileStore,
};
use tauri::State;

use crate::{commands::dto::{ActionResultDto, SubscriptionDto}, ipc_client::DaemonClient, state::AppBackendState};

const MAX_SUB_URL_BYTES: usize = 8192;
const MAX_HWID_BYTES: usize = 256;
const MAX_TAG_BYTES: usize = 512;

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
        Ok(_) => Ok(Vec::new()),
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

/// Removes a subscription by `tag`, purges its profiles, and syncs/reloads daemon WAL cache.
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
    for profile_id in doomed { let _ = state.ipc.send_once_no_spawn(&IpcCommand::DeleteProfile { profile_id }); }
    if sub_rm && matches!(state.ipc.send_once_no_spawn(&IpcCommand::Status), Ok(IpcResponse::Status { connected: false, .. })) {
        let _ = state.ipc.send_once_no_spawn(&IpcCommand::Shutdown);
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
    })
    .await.map_err(|e| format!("Ошибка обновления подписки: {e}"))?
}

fn dispatch_import_parts(ipc: &DaemonClient, data_dir: &Path, url: String, hwid: Option<String>) -> Result<ActionResultDto, String> {
    match ipc.send(&IpcCommand::ImportSub { url: url.clone(), hwid: hwid.clone() }) {
        Ok(IpcResponse::Ok { message }) => Ok(ActionResultDto { ok: true, message }),
        Ok(IpcResponse::Error { message, .. }) => Err(message),
        Ok(other) => Ok(ActionResultDto { ok: true, message: format!("{other:?}") }),
        Err(_) => import_local(data_dir, &url, hwid),
    }
}

fn import_local(data_dir: &Path, url: &str, hwid: Option<String>) -> Result<ActionResultDto, String> {
    let mut ctrl = DaemonController::open(data_dir, true)?;
    let ua = ctrl.profiles().settings().custom_sub_ua.trim();
    let user_agent = if ua.is_empty() { DEFAULT_SUB_UA.to_owned() } else { ua.to_owned() };
    let opts = SubscriptionRequestOptions { user_agent, hwid, ..SubscriptionRequestOptions::default() };
    let (_, message) = ctrl.import_subscription_with_options(url, &opts)?;
    Ok(ActionResultDto { ok: true, message })
}

fn compute_opt_in_hwid(data_dir: &Path, tag: &str) -> String {
    let host = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "unknown".into());
    let digest = blake3_hash(format!("{host}|{}|{tag}", data_dir.display()).as_bytes());
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] { let _ = write!(hex, "{b:02x}"); }
    hex
}

fn overlay_local_partner_fields(data_dir: &Path, list: &mut [SubscriptionDto]) {
    let by_tag: HashMap<_, _> = read_local_subscriptions(data_dir).into_iter().map(|s| (s.tag.clone(), s)).collect();
    for dto in list.iter_mut() {
        if let Some(src) = by_tag.get(&dto.tag) {
            dto.policy_flags |= src.policy_flags;
            (dto.hwid_active, dto.hwid_limit, dto.hwid_reset_url, dto.mirrors_count, dto.is_crypt_verified) =
                (src.hwid_active, src.hwid_limit, src.hwid_reset_url.clone(), src.mirrors_count, src.is_crypt_verified);
        }
    }
}

fn read_local_subscriptions(data_dir: &Path) -> Vec<SubscriptionDto> {
    let Ok(store) = ProfileStore::open(data_dir.join("profiles.wal")) else { return Vec::new(); };
    let mut out: Vec<_> = store.list_subscriptions().into_iter().map(SubscriptionDto::from_entry).collect();
    out.sort_by(|a, b| a.tag.cmp(&b.tag));
    out
}

fn validate_clean<'a>(raw: &'a str, max: usize, label: &str) -> Result<&'a str, String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > max || t.bytes().any(|b| b < 0x20 || b == 0x7F) { return Err(format!("Некорректный {label}")); }
    Ok(t)
}

fn validate_subscription_url(raw: &str) -> Result<String, String> {
    let unwrapped = unwrap_subscription_input_url(validate_clean(raw, MAX_SUB_URL_BYTES, "URL подписки")?);
    validate_clean(&unwrapped, MAX_SUB_URL_BYTES, "URL подписки")?;
    parse_http_url(&unwrapped).map_err(|e| format!("Некорректный URL подписки: {e}"))?;
    Ok(unwrapped)
}

fn validate_opt_hwid(hwid: Option<String>) -> Result<Option<String>, String> {
    match hwid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(raw) => Ok(Some(validate_clean(raw, MAX_HWID_BYTES, "HWID")?.to_owned())),
    }
}
