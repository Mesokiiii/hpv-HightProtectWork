//! Post-quantum hybrid-signed update check, offline verification, and one-click apply commands.

#[cfg(windows)]
use std::path::Path;

use new_hpw::ipc::commands::IpcCommand;
use new_hpw::protocol::decode_base64_flexible;
use new_hpw::updater::pipeline::{
    check_manifest_url, current_app_semver, download_and_stage_update, prepare_safe_apply,
    verify_signed_manifest_offline, UpdateTrustAnchor, VerifiedUpdateInfo, DEFAULT_MANIFEST_URL,
};
use tauri::{AppHandle, State};

#[path = "updates_verify.rs"]
mod updates_verify;

use crate::commands::dto::PqUpdatePayload;
use crate::state::AppBackendState;
use updates_verify::{capture_staged_digest, lock_and_reverify_installer};

const MAX_OFFLINE_B64_BYTES: usize = 393_216;

fn resolve_manifest_url(manifest_url: Option<String>) -> String {
    manifest_url.as_deref().map(str::trim).filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_MANIFEST_URL).to_owned()
}

fn payload_from_result(res: Result<VerifiedUpdateInfo, impl core::fmt::Display>) -> PqUpdatePayload {
    match res {
        Ok(info) => PqUpdatePayload::from_verified(info),
        Err(err) => PqUpdatePayload::from_verified(VerifiedUpdateInfo::failed(current_app_semver(), err.to_string())),
    }
}

/// Fetches and cryptographically verifies a PQ hybrid-signed release manifest over HTTPS.
#[tauri::command]
pub async fn check_pq_update(
    state: State<'_, AppBackendState>, manifest_url: Option<String>,
) -> Result<PqUpdatePayload, String> {
    let url = resolve_manifest_url(manifest_url);
    let payload = tauri::async_runtime::spawn_blocking(move || {
        payload_from_result(check_manifest_url(&url, &UpdateTrustAnchor::default_pinned()))
    }).await.map_err(|e| format!("Ошибка проверки обновления: {e}"))?;
    state.set_last_update(payload.clone());
    Ok(payload)
}

/// Verifies a base64-encoded hybrid-signed release manifest completely offline.
#[tauri::command]
pub fn verify_pq_manifest_offline(
    state: State<'_, AppBackendState>, raw_manifest_b64: String,
) -> Result<PqUpdatePayload, String> {
    let trimmed = raw_manifest_b64.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_OFFLINE_B64_BYTES {
        return Err("manifest base64 payload empty or exceeds size limit".to_owned());
    }
    let raw = decode_base64_flexible(trimmed).map_err(|e| format!("invalid base64 manifest: {e}"))?;
    let payload = payload_from_result(verify_signed_manifest_offline(&raw, &UpdateTrustAnchor::default_pinned()));
    state.set_last_update(payload.clone());
    Ok(payload)
}

/// Downloads, verifies, locks, re-hashes against swap races, and launches the update installer.
#[tauri::command]
pub async fn apply_pq_update(
    app: AppHandle, state: State<'_, AppBackendState>, manifest_url: Option<String>,
) -> Result<PqUpdatePayload, String> {
    let (url, data_dir, ipc) = (resolve_manifest_url(manifest_url), state.data_dir.clone(), state.ipc.clone());
    let stage_dir = data_dir.join("updates");

    let (downloaded, digest) = tauri::async_runtime::spawn_blocking(move || {
        let trust = UpdateTrustAnchor::default_pinned();
        let dl = download_and_stage_update(&url, &stage_dir, &trust)
            .map_err(|e| format!("Не удалось загрузить или проверить обновление: {e}"))?;
        let digest = capture_staged_digest(&dl.staged_path, &stage_dir, &dl.manifest_info)?;
        let _ = ipc.send_once_no_spawn(&IpcCommand::Disconnect);
        let _ = ipc.send_once_no_spawn(&IpcCommand::Shutdown);
        let _ = prepare_safe_apply(&data_dir, false);
        Ok::<_, String>((dl, digest))
    }).await.map_err(|e| format!("Ошибка потока обновления: {e}"))??;

    let mut payload = PqUpdatePayload::from_verified(downloaded.manifest_info);
    let (_locked_file, auth_warn) = lock_and_reverify_installer(
        &downloaded.staged_path, &state.data_dir.join("updates"), &digest,
    )?;

    #[cfg(windows)]
    {
        let install_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .ok_or_else(|| "Не удалось определить папку установки приложения".to_owned())?;
        spawn_installer_detached(&downloaded.staged_path, &install_dir)?;
        drop(_locked_file);
        payload.status_message = match auth_warn {
            Some(warn) => format!("Обновление v{} проверено ({warn}), перезапуск…", downloaded.version),
            None => format!("Обновление v{} проверено, перезапуск…", downloaded.version),
        };
        state.set_last_update(payload.clone());
        std::thread::spawn(move || { std::thread::sleep(std::time::Duration::from_millis(250)); app.exit(0); });
        Ok(payload)
    }
    #[cfg(not(windows))]
    {
        let _ = (app, auth_warn, _locked_file);
        payload.status_message = format!("Обновление v{} проверено и сохранено: {}", downloaded.version, downloaded.staged_path.display());
        state.set_last_update(payload.clone());
        Ok(payload)
    }
}

#[cfg(windows)]
fn spawn_installer_detached(installer: &Path, install_dir: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    std::process::Command::new(installer)
        .args(["--update-dir"]).arg(install_dir)
        .args(["--silent", "--relaunch", "--wait-pid"]).arg(std::process::id().to_string())
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .creation_flags(0x0000_0008 | 0x0000_0200)
        .spawn().map(|_| ()).map_err(|e| format!("Не удалось запустить установщик обновления: {e}"))
}
