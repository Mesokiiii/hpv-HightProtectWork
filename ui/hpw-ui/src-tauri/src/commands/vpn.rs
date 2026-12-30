//! VPN tunnel control, kill-switch, system proxy, and OS network-heal commands.

use std::net::SocketAddr;

use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::os::net::resilience::heal::heal_network_state;
use tauri::State;

use crate::commands::dto::{ActionResult, NetHealPayload};
use crate::ipc_client::DaemonClient;
use crate::state::AppBackendState;

const MAX_PROFILE_ID_BYTES: usize = 256;

/// Connects the background daemon to validated `profile_id` in proxy or TUN mode.
#[tauri::command]
pub async fn connect_profile(
    state: State<'_, AppBackendState>,
    profile_id: String,
    tun_mode: bool,
) -> Result<ActionResult, String> {
    let clean_id = validate_profile_id(&profile_id)?;
    let ipc = state.ipc.clone();
    tauri::async_runtime::spawn_blocking(move || {
        ipc_action(&ipc, &IpcCommand::Connect { profile_id: clean_id, tun_mode })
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
    let data_dir = state.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        crate::daemon_spawn::elevate_daemon_locked(ipc.config(), &ipc, &data_dir)?;
        Ok(ActionResult { ok: true, message: "Служба перезапущена с правами администратора".to_owned() })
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

/// Enables (loopback-only `host:port`) or clears the OS system proxy setting via `hpwd`.
#[tauri::command]
pub fn set_system_proxy(
    state: State<'_, AppBackendState>,
    host_port: Option<String>,
) -> Result<ActionResult, String> {
    let normalized = match host_port.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(hp) => Some(validate_loopback_host_port(hp)?),
    };
    ipc_action(&state.ipc, &IpcCommand::SetSystemProxy { host_port: normalized })
}

/// Runs crash/network self-healing via live `hpwd` (never auto-spawning) or directly offline.
#[tauri::command]
pub async fn run_net_heal(
    state: State<'_, AppBackendState>,
    dry_run: bool,
) -> Result<NetHealPayload, String> {
    let ipc = state.ipc.clone();
    let data_dir = state.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        if ipc.is_daemon_online() {
            return match ipc.send_once_no_spawn(&IpcCommand::NetHeal { dry_run })? {
                IpcResponse::Ok { message } => Ok(parse_daemon_net_heal(&message, dry_run)),
                IpcResponse::Error { message, .. } => Err(message),
                other => Err(format!("Неожиданный ответ службы для net_heal: {other:?}")),
            };
        }
        let report = heal_network_state(&data_dir, true, dry_run)
            .map_err(|e| format!("Ошибка восстановления сети: {e}"))?;
        Ok(NetHealPayload::from(report))
    })
    .await
    .map_err(|e| format!("Ошибка восстановления сети: {e}"))?
}

pub(crate) fn validate_profile_id(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > MAX_PROFILE_ID_BYTES || t.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err("invalid profile_id".to_owned());
    }
    Ok(t.to_owned())
}

pub(crate) fn validate_loopback_host_port(raw: &str) -> Result<String, String> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        if addr.ip().is_loopback() && addr.port() > 0 {
            return Ok(raw.to_owned());
        }
        return Err("system proxy must bind strictly to a loopback address".to_owned());
    }
    if let Some((host, p)) = raw.rsplit_once(':') {
        let port = p.parse::<u16>().ok().filter(|&n| n > 0)
            .ok_or_else(|| "invalid system proxy port".to_owned())?;
        if host.eq_ignore_ascii_case("localhost") {
            return Ok(format!("localhost:{port}"));
        }
    }
    Err("system proxy must be loopback host:port (127.0.0.1, [::1], or localhost)".to_owned())
}

fn parse_daemon_net_heal(summary: &str, dry_run: bool) -> NetHealPayload {
    let mut lines = summary.lines();
    let header = lines.next().unwrap_or_default();
    let flag = |key: &str| header.split_whitespace().find_map(|tok| tok.strip_prefix(key)).is_some_and(|v| v == "true");
    let orphan_pid = header.split_whitespace().find_map(|tok| tok.strip_prefix("orphan=pid=")).and_then(|v| v.parse::<u32>().ok());
    let mut actions: Vec<String> = lines.map(|l| l.trim_start().strip_prefix("- ").unwrap_or(l.trim()).to_owned()).filter(|l| !l.is_empty()).collect();
    if actions.is_empty() && !summary.trim().is_empty() { actions.push(summary.to_owned()); }
    NetHealPayload {
        journal_found: flag("journal_found="), orphan_pid, proxy_restored: flag("proxy="),
        firewall_cleaned: flag("firewall="), routes_cleaned: flag("routes="), dns_flushed: flag("dns="),
        journal_cleared: flag("cleared="), dry_run: dry_run || header.contains("(dry-run)"),
        actions, summary: summary.to_owned(),
    }
}

fn ipc_action(ipc: &DaemonClient, cmd: &IpcCommand) -> Result<ActionResult, String> {
    match ipc.send(cmd)? {
        IpcResponse::Ok { message } => Ok(ActionResult { ok: true, message }),
        IpcResponse::Error { message, .. } => Err(message),
        other => Err(format!("Неожиданный ответ службы: {other:?}")),
    }
}
