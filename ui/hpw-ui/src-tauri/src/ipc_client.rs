//! Short-lived burst KMAC256 IPC client talking to `hpwd`.
//!
//! Only retries on connection/key errors (never blindly replays mutating commands after protocol errors).

use std::path::{Path, PathBuf};

use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::ipc::wire::session_key::{default_ipc_key_dir, read_session_key};
use new_hpw::ipc::IpcError;

use crate::deep_link::extract_uri_from_argv;

/// Default `hpwd` session identifier matching NSIS service and `hpw-tray`.
pub const DEFAULT_SESSION_ID: &str = "hpwd";

/// Resolved `hpwd` endpoint parameters parsed from CLI arguments or environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcEndpointConfig {
    pub session_id: String,
    pub key_dir: PathBuf,
}

impl Default for IpcEndpointConfig {
    fn default() -> Self {
        Self {
            session_id: std::env::var("HPW_SESSION_ID").ok().filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_SESSION_ID.to_owned()),
            key_dir: std::env::var("HPW_KEY_DIR").ok().filter(|s| !s.is_empty())
                .map(PathBuf::from).unwrap_or_else(default_ipc_key_dir),
        }
    }
}

/// Parses `--session`, `--key-dir`, and optional startup deep-link URI from CLI args.
pub fn parse_launch_config<I: IntoIterator<Item = String>>(args: I) -> (IpcEndpointConfig, Option<String>) {
    let raw: Vec<String> = args.into_iter().collect();
    let (mut cfg, mut idx) = (IpcEndpointConfig::default(), 0usize);
    while idx < raw.len() {
        let arg = &raw[idx];
        if arg == "--session" && idx + 1 < raw.len() { cfg.session_id = raw[idx + 1].clone(); idx += 2; }
        else if let Some(v) = arg.strip_prefix("--session=").filter(|s| !s.is_empty()) { cfg.session_id = v.to_owned(); idx += 1; }
        else if arg == "--key-dir" && idx + 1 < raw.len() { cfg.key_dir = PathBuf::from(&raw[idx + 1]); idx += 2; }
        else if let Some(v) = arg.strip_prefix("--key-dir=").filter(|s| !s.is_empty()) { cfg.key_dir = PathBuf::from(v); idx += 1; }
        else { idx += 1; }
    }
    let startup_uri = extract_uri_from_argv(&raw);
    (cfg, startup_uri)
}

/// Stateless burst IPC client for `hpwd`.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    cfg: IpcEndpointConfig,
    data_dir: PathBuf,
}

impl DaemonClient {
    /// Creates a new burst client targeting `cfg` and passing `data_dir` on auto-spawn.
    pub fn new(cfg: IpcEndpointConfig, data_dir: PathBuf) -> Self { Self { cfg, data_dir } }

    /// Returns `true` when `session.key` is currently readable (daemon appears online).
    pub fn is_daemon_online(&self) -> bool {
        read_session_key(&self.cfg.key_dir, &self.cfg.session_id).is_ok()
    }

    /// Sends a single KMAC256-authenticated command and returns the verified response.
    pub fn send(&self, cmd: &IpcCommand) -> Result<IpcResponse, String> {
        let mut res = self.send_batch(core::slice::from_ref(cmd))?;
        res.pop().ok_or_else(|| "Пустой ответ службы подключения".to_owned())
    }

    /// Sends `cmd` once using an existing `session.key`, never spawning `hpwd`.
    pub fn send_once_no_spawn(&self, cmd: &IpcCommand) -> Result<IpcResponse, String> {
        let token = read_session_key(&self.cfg.key_dir, &self.cfg.session_id)
            .map_err(|_| "Служба подключения не запущена".to_owned())?;
        let mut res = self.send_batch_once(core::slice::from_ref(cmd), token)
            .map_err(|(_, e)| format_ipc_err(&e))?;
        res.pop().ok_or_else(|| "Пустой ответ службы подключения".to_owned())
    }

    /// Executes commands over one short-lived connection; retries ONLY on connect/key failure.
    pub fn send_batch(&self, cmds: &[IpcCommand]) -> Result<Vec<IpcResponse>, String> {
        let token = match read_session_key(&self.cfg.key_dir, &self.cfg.session_id) {
            Ok(tok) => tok,
            Err(_) => crate::daemon_spawn::ensure_hpwd_running(&self.cfg, &self.data_dir, None)?,
        };
        let raw_bytes = token.0;
        match self.send_batch_once(cmds, token) {
            Ok(out) => Ok(out),
            Err((true, _)) => {
                let fresh = crate::daemon_spawn::ensure_hpwd_running(&self.cfg, &self.data_dir, Some(raw_bytes))?;
                self.send_batch_once(cmds, fresh).map_err(|(_, e)| format_ipc_err(&e))
            }
            Err((false, err)) => Err(format_ipc_err(&err)),
        }
    }

    /// Returns `Err((is_connect_error, err))` so callers never retry post-connect protocol errors.
    fn send_batch_once(
        &self, cmds: &[IpcCommand], token: new_hpw::ipc::wire::IpcAuthToken,
    ) -> Result<Vec<IpcResponse>, (bool, IpcError)> {
        #[cfg(windows)]
        {
            let mut client = new_hpw::ipc::pipe::IpcClient::connect_named_pipe(&self.cfg.session_id, token)
                .map_err(|e| (true, e))?;
            cmds.iter().map(|c| client.call(c).map_err(|e| (false, e))).collect()
        }
        #[cfg(target_os = "linux")]
        {
            let mut client = new_hpw::ipc::unix::UnixIpcClient::connect_session(&self.cfg.session_id, token)
                .map_err(|e| (true, e))?;
            cmds.iter().map(|c| client.call(c).map_err(|e| (false, e))).collect()
        }
        #[cfg(all(not(windows), not(target_os = "linux")))]
        {
            let _ = (token, cmds);
            Err((false, IpcError::Io("IPC-транспорт поддерживается только на Windows и Linux".into())))
        }
    }

    #[inline] pub fn config(&self) -> &IpcEndpointConfig { &self.cfg }
    #[inline] pub fn data_dir(&self) -> &Path { &self.data_dir }
}

fn format_ipc_err(err: &IpcError) -> String { format!("Ошибка связи со службой: {err}") }
