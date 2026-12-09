//! Short-lived burst KMAC256 IPC client talking to `hpwd`.
//!
//! Reads the per-boot 256-bit `session.key` via `new_hpw::ipc::wire::session_key`,
//! opens a Windows Named Pipe or Linux UDS connection, exchanges authenticated
//! command frames, and immediately drops the stream for minimal idle RAM.

use std::path::PathBuf;

use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::ipc::wire::session_key::{default_ipc_key_dir, read_session_key};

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
            session_id: std::env::var("HPW_SESSION_ID")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_SESSION_ID.to_owned()),
            key_dir: std::env::var("HPW_KEY_DIR")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(default_ipc_key_dir),
        }
    }
}

/// Parses `--session`, `--key-dir`, and optional startup deep-link URI from CLI args.
pub fn parse_launch_config<I>(args: I) -> (IpcEndpointConfig, Option<String>)
where
    I: IntoIterator<Item = String>,
{
    let raw: Vec<String> = args.into_iter().collect();
    let mut cfg = IpcEndpointConfig::default();
    let mut idx = 0usize;
    while idx < raw.len() {
        let arg = &raw[idx];
        if arg == "--session" && idx + 1 < raw.len() {
            cfg.session_id = raw[idx + 1].clone();
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--session=") {
            if !val.is_empty() {
                cfg.session_id = val.to_owned();
            }
            idx += 1;
        } else if arg == "--key-dir" && idx + 1 < raw.len() {
            cfg.key_dir = PathBuf::from(&raw[idx + 1]);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--key-dir=") {
            if !val.is_empty() {
                cfg.key_dir = PathBuf::from(val);
            }
            idx += 1;
        } else {
            idx += 1;
        }
    }
    let startup_uri = extract_uri_from_argv(&raw);
    (cfg, startup_uri)
}

/// Stateless burst IPC client for `hpwd`.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    cfg: IpcEndpointConfig,
}

impl DaemonClient {
    /// Creates a new burst client targeting `cfg`.
    pub fn new(cfg: IpcEndpointConfig) -> Self {
        Self { cfg }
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
        let mut res = self.send_batch_once(core::slice::from_ref(cmd), token)?;
        res.pop().ok_or_else(|| "Пустой ответ службы подключения".to_owned())
    }

    /// Executes a sequence of commands over one short-lived authenticated connection.
    pub fn send_batch(&self, cmds: &[IpcCommand]) -> Result<Vec<IpcResponse>, String> {
        let token = match read_session_key(&self.cfg.key_dir, &self.cfg.session_id) {
            Ok(tok) => tok,
            Err(_) => crate::daemon_spawn::ensure_hpwd_running(&self.cfg, None)?,
        };
        let raw_bytes = token.0;
        match self.send_batch_once(cmds, token) {
            Ok(out) => Ok(out),
            Err(_) => {
                let fresh = crate::daemon_spawn::ensure_hpwd_running(&self.cfg, Some(raw_bytes))?;
                self.send_batch_once(cmds, fresh)
            }
        }
    }

    fn send_batch_once(
        &self,
        cmds: &[IpcCommand],
        token: new_hpw::ipc::wire::IpcAuthToken,
    ) -> Result<Vec<IpcResponse>, String> {
        #[cfg(windows)]
        {
            let mut client = new_hpw::ipc::pipe::IpcClient::connect_named_pipe(&self.cfg.session_id, token)
                .map_err(|e| format!("Служба подключения не отвечает: {e}"))?;
            cmds.iter()
                .map(|c| client.call(c).map_err(|e| format!("Ошибка связи со службой: {e}")))
                .collect()
        }
        #[cfg(target_os = "linux")]
        {
            let mut client = new_hpw::ipc::unix::UnixIpcClient::connect_session(&self.cfg.session_id, token)
                .map_err(|e| format!("Служба подключения не отвечает: {e}"))?;
            cmds.iter()
                .map(|c| client.call(c).map_err(|e| format!("Ошибка связи со службой: {e}")))
                .collect()
        }
        #[cfg(all(not(windows), not(target_os = "linux")))]
        {
            let _ = (token, cmds);
            Err("IPC-транспорт поддерживается только на Windows и Linux".to_owned())
        }
    }

    #[inline]
    pub fn config(&self) -> &IpcEndpointConfig { &self.cfg }
}
