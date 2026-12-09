//! VPN tunnel control, kill-switch, system proxy, and OS network-heal commands.

use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::os::net::resilience::heal::heal_network_state;
use tauri::State;

use crate::commands::dto::{ActionResult, NetHealPayload};
use crate::ipc_client::DaemonClient;
use crate::state::AppBackendState;

/// Connects the background daemon to `profile_id` in proxy or TUN mode without blocking WebView.
#[tauri::command]
pub async fn connect_profile(
    state: State<'_, AppBackendState>,
    profile_id: String,
    tun_mode: bool,
) -> Result<ActionResult, String> {
    let ipc = state.ipc.clone();
    tauri::async_runtime::spawn_blocking(move || {
        ipc_action(&ipc, &IpcCommand::Connect { profile_id, tun_mode })
    })
    .await
    .map_err(|e| format!("Ошибка подключения: {e}"))?
}

/// Disconnects any active VPN session in `hpwd` without blocking WebView.
#[tauri::command]
pub async fn disconnect_vpn(state: State<'_, AppBackendState>) -> Result<ActionResult, String> {
    let ipc = state.ipc.clone();
    tauri::async_runtime::spawn_blocking(move || ipc_action(&ipc, &IpcCommand::Disconnect))
        .await
        .map_err(|e| format!("Ошибка отключения: {e}"))?
}

/// Restarts `hpwd` with administrator privileges (Windows UAC) so TUN mode can start.
#[tauri::command]
pub async fn elevate_daemon_for_tun(
    state: State<'_, AppBackendState>,
) -> Result<ActionResult, String> {
    let ipc = state.ipc.clone();
    tauri::async_runtime::spawn_blocking(move || {
        crate::daemon_spawn::elevate_daemon_locked(ipc.config(), &ipc)?;
        Ok(ActionResult {
            ok: true,
            message: "Служба перезапущена с правами администратора".to_owned(),
        })
    })
    .await
    .map_err(|e| format!("Ошибка перезапуска службы: {e}"))?
}

/// Arms or disarms the OS-level kill switch via `hpwd`.
#[tauri::command]
pub fn set_kill_switch(
    state: State<'_, AppBackendState>,
    enabled: bool,
) -> Result<ActionResult, String> {
    ipc_action(&state.ipc, &IpcCommand::SetKillSwitch { enabled })
}

/// Enables or clears the OS system proxy setting via `hpwd`.
#[tauri::command]
pub fn set_system_proxy(
    state: State<'_, AppBackendState>,
    host_port: Option<String>,
) -> Result<ActionResult, String> {
    let normalized = host_port.filter(|s| !s.trim().is_empty());
    ipc_action(&state.ipc, &IpcCommand::SetSystemProxy { host_port: normalized })
}

/// Runs crash/network self-healing (via privileged `hpwd` when live, or local engine).
#[tauri::command]
pub async fn run_net_heal(
    state: State<'_, AppBackendState>,
    dry_run: bool,
) -> Result<NetHealPayload, String> {
    let ipc = state.ipc.clone();
    let data_dir = state.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        if !dry_run {
            if let Ok(IpcResponse::Ok { message }) =
                ipc.send(&IpcCommand::NetHeal { dry_run: false })
            {
                return Ok(NetHealPayload {
                    journal_found: false,
                    orphan_pid: None,
                    proxy_restored: true,
                    firewall_cleaned: true,
                    routes_cleaned: true,
                    dns_flushed: true,
                    journal_cleared: true,
                    dry_run: false,
                    actions: vec![message.clone()],
                    summary: message,
                });
            }
        }
        let report = heal_network_state(&data_dir, true, dry_run)
            .map_err(|e| format!("Ошибка восстановления сети: {e}"))?;
        Ok(NetHealPayload::from(report))
    })
    .await
    .map_err(|e| format!("Ошибка восстановления сети: {e}"))?
}

fn ipc_action(ipc: &DaemonClient, cmd: &IpcCommand) -> Result<ActionResult, String> {
    match ipc.send(cmd)? {
        IpcResponse::Ok { message } => Ok(ActionResult { ok: true, message }),
        IpcResponse::Error { message, .. } => Err(message),
        other => Ok(ActionResult { ok: true, message: format!("{other:?}") }),
    }
}
