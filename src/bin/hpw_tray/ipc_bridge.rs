//! Short-lived burst KMAC256 IPC client bridging `hpw-tray` to `hpwd`.
//!
//! Opens a single authenticated Named Pipe (Windows) or Unix Domain Socket (Linux),
//! executes the command burst, drops the transport immediately, and trims working set.

use std::path::PathBuf;

use new_hpw::app::daemon::service::default_data_dir;
use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::ipc::wire::session_key::default_ipc_key_dir;
#[cfg(any(windows, target_os = "linux"))]
use new_hpw::ipc::wire::session_key::read_session_key;
use new_hpw::os::win32::memory::working_set::trim_working_set;
use new_hpw::storage::ProfileStore;

use crate::args::{TrayConfig, DEFAULT_SESSION_ID};

const FALLBACK_PROFILE_ID: &str = "default-pq";

/// Outcome of a burst `Connect` / `Disconnect` toggle against `hpwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToggleOutcome {
    pub connected: bool,
    pub message: String,
}

/// Resolves the KMAC256 session-key directory (`--key-dir` override or platform default).
pub fn resolve_key_dir(cfg: &TrayConfig) -> PathBuf {
    cfg.key_dir.clone().unwrap_or_else(default_ipc_key_dir)
}

/// Sends one KMAC256-authenticated [`IpcCommand`], drops the stream, and trims working set.
pub fn send_ipc_command(cfg: &TrayConfig, cmd: &IpcCommand) -> Result<IpcResponse, String> {
    run_burst(cfg, |client| client.call_cmd(cmd))
}

/// Queries live daemon status and toggles between `Connect` and `Disconnect` in one burst.
pub fn toggle_connection(cfg: &TrayConfig) -> Result<ToggleOutcome, String> {
    let is_default = cfg.session_id == DEFAULT_SESSION_ID;
    run_burst(cfg, |client| toggle_on_client(client, is_default))
}

/// Formats an [`IpcResponse`] into a concise single-line user message.
pub fn format_response_message(resp: &IpcResponse) -> Result<String, String> {
    match resp {
        IpcResponse::Ok { message } => Ok(message.clone()),
        IpcResponse::Pong => Ok("pong".to_string()),
        IpcResponse::Status { .. } => Ok(format_status_summary(resp)),
        IpcResponse::Error { code, message } => Err(format!("daemon error ({code}): {message}")),
        _ => Ok("ok".to_string()),
    }
}

/// Formats an [`IpcResponse::Status`] for tray hover tooltips and Waybar/CLI status bars.
pub fn format_status_summary(resp: &IpcResponse) -> String {
    match resp {
        IpcResponse::Status {
            connected, active_profile, tun_mode,
            kill_switch, kill_switch_desired, kill_switch_lockdown, ..
        } => {
            let state = if *connected { "Connected" } else { "Disconnected" };
            let prof = active_profile.as_deref().unwrap_or("none");
            let mode = if *tun_mode { "TUN" } else { "Proxy" };
            let ks = if *kill_switch_lockdown { "LOCKDOWN" }
                else if *kill_switch { "KS:ON" }
                else if *kill_switch_desired { "KS:WAIT" }
                else { "KS:OFF" };
            format!("{state} | {prof} | {mode} | {ks}")
        }
        IpcResponse::Error { code, message } => format!("Error ({code}): {message}"),
        _ => "Unknown status".to_string(),
    }
}

trait BurstClient {
    fn call_cmd(&mut self, cmd: &IpcCommand) -> Result<IpcResponse, String>;
}

#[cfg(windows)]
impl BurstClient for new_hpw::ipc::pipe::IpcClient<new_hpw::ipc::pipe::WinNamedPipeStream> {
    fn call_cmd(&mut self, cmd: &IpcCommand) -> Result<IpcResponse, String> {
        self.call(cmd).map_err(|e| format!("IPC call failed: {e}"))
    }
}

#[cfg(target_os = "linux")]
impl BurstClient for new_hpw::ipc::unix::UnixIpcClient {
    fn call_cmd(&mut self, cmd: &IpcCommand) -> Result<IpcResponse, String> {
        self.call(cmd).map_err(|e| format!("IPC call failed: {e}"))
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn run_burst<R>(cfg: &TrayConfig, f: impl FnOnce(&mut dyn BurstClient) -> Result<R, String>) -> Result<R, String> {
    let key_dir = resolve_key_dir(cfg);
    let token = read_session_key(&key_dir, &cfg.session_id)
        .map_err(|e| format!("failed to read IPC key in '{}': {e}", key_dir.display()))?;
    #[cfg(windows)]
    let mut client = new_hpw::ipc::pipe::IpcClient::connect_named_pipe(&cfg.session_id, token)
        .map_err(|e| format!("named pipe connect '{}' failed: {e}", cfg.session_id))?;
    #[cfg(target_os = "linux")]
    let mut client = new_hpw::ipc::unix::UnixIpcClient::connect_session(&cfg.session_id, token)
        .map_err(|e| format!("unix socket connect '{}' failed: {e}", cfg.session_id))?;
    let result = f(&mut client);
    drop(client);
    let _ = trim_working_set();
    result
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn run_burst<R>(_cfg: &TrayConfig, _f: impl FnOnce(&mut dyn BurstClient) -> Result<R, String>) -> Result<R, String> {
    let _ = trim_working_set();
    Err("burst IPC transport requires Windows or Linux".to_string())
}

fn toggle_on_client(client: &mut dyn BurstClient, is_default_session: bool) -> Result<ToggleOutcome, String> {
    match client.call_cmd(&IpcCommand::Status)? {
        IpcResponse::Status { connected: true, .. }
        | IpcResponse::Status { kill_switch_lockdown: true, .. } => {
            let resp = client.call_cmd(&IpcCommand::Disconnect)?;
            Ok(ToggleOutcome { connected: false, message: format_response_message(&resp)? })
        }
        IpcResponse::Status { connected: false, active_profile, tun_mode, .. } => {
            let profile_id = pick_connect_profile(client, active_profile.clone());
            let use_tun = if is_default_session && !tun_mode && active_profile.is_none() {
                resolve_preferred_tun_mode(tun_mode)
            } else {
                tun_mode
            };
            let resp = client.call_cmd(&IpcCommand::Connect { profile_id, tun_mode: use_tun })?;
            Ok(ToggleOutcome { connected: true, message: format_response_message(&resp)? })
        }
        IpcResponse::Error { code, message } => Err(format!("status error ({code}): {message}")),
        _ => Err("unexpected response to Status".to_string()),
    }
}

fn resolve_preferred_tun_mode(fallback: bool) -> bool {
    let wal = default_data_dir().join("profiles.wal");
    if !wal.exists() { return fallback; }
    ProfileStore::open(&wal).map(|s| s.settings().tun_mode).unwrap_or(fallback)
}

fn pick_connect_profile(client: &mut dyn BurstClient, active: Option<String>) -> String {
    if let Some(id) = active.filter(|s| !s.is_empty()) { return id; }
    if let Ok(IpcResponse::Profiles(list)) = client.call_cmd(&IpcCommand::ListProfiles) {
        if let Some(first) = list.into_iter().next() { return first.id; }
    }
    FALLBACK_PROFILE_ID.to_string()
}
