//! Authenticated IPC daemon service lifecycle (Windows Named Pipe & Linux UDS loops).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::app::daemon::controller::DaemonController;
use crate::ipc::commands::AuthenticatedDispatcher;
use crate::ipc::pipe::{MemoryPipeChannel, MemoryPipeEnd};
#[cfg(any(windows, target_os = "linux"))]
use crate::ipc::wire::session_key::default_ipc_key_dir;
use crate::ipc::wire::{IpcAuthToken, SessionKeyFile};
use crate::ipc::IpcError;
#[cfg(any(windows, target_os = "linux"))]
use crate::os::win32::memory::working_set::trim_working_set;
use crate::os::win32::random_array;

pub use super::burst::MAX_IPC_WORKERS;

/// Resolves the default user-scoped data directory for `new_hpw` WAL storage.
pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var("LOCALAPPDATA").ok().filter(|v| !v.is_empty()) {
            return PathBuf::from(local).join("new_hpw");
        }
        std::env::temp_dir().join("new_hpw")
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var("XDG_DATA_HOME").ok().filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("new_hpw");
        }
        if let Some(home) = std::env::var("HOME").ok().filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(".local").join("share").join("new_hpw");
        }
        std::env::temp_dir().join("new_hpw")
    }
}

/// Daemon runtime wiring `DaemonController` with authenticated IPC dispatch.
pub struct DaemonService {
    controller: DaemonController,
    auth_token: IpcAuthToken,
    session_id: String,
}

impl DaemonService {
    /// Creates a daemon service with a freshly generated CSPRNG session token.
    pub fn new(controller: DaemonController, session_id: impl Into<String>) -> Result<Self, String> {
        let key: [u8; 32] = random_array().map_err(|e| format!("CSPRNG failed: {e}"))?;
        Ok(Self { controller, auth_token: IpcAuthToken::new(key), session_id: session_id.into() })
    }

    /// Creates a service with an explicit pre-shared `IpcAuthToken` (useful for tests/CLI).
    pub fn with_token(
        controller: DaemonController,
        session_id: impl Into<String>,
        auth_token: IpcAuthToken,
    ) -> Self {
        Self { controller, auth_token, session_id: session_id.into() }
    }

    pub fn controller(&self) -> &DaemonController { &self.controller }
    pub fn controller_mut(&mut self) -> &mut DaemonController { &mut self.controller }
    pub fn auth_token(&self) -> &IpcAuthToken { &self.auth_token }
    pub fn session_id(&self) -> &str { &self.session_id }

    /// Atomically publishes this daemon's 32-byte KMAC256 secret into `<dir>/hpwd-<id>.key`.
    pub fn write_session_key(&self, dir: &Path) -> Result<SessionKeyFile, IpcError> {
        SessionKeyFile::write_atomic(dir, &self.session_id, self.auth_token.as_bytes())
    }

    /// Serves authenticated IPC frames over any `Read + Write` stream until shutdown or EOF.
    pub fn serve_stream(&mut self, stream: &mut (impl Read + Write)) -> Result<(), IpcError> {
        let mut disp = AuthenticatedDispatcher::new(self.auth_token.clone());
        disp.serve_loop(stream, &mut self.controller)
    }

    /// Creates an in-memory authenticated pipe pair for zero-OS-mutation tests and loopback IPC.
    pub fn memory_pair() -> (MemoryPipeEnd, MemoryPipeEnd) { MemoryPipeChannel::pair() }

    #[cfg(any(windows, target_os = "linux"))]
    fn run_sync_accept<S: Read + Write>(
        &mut self,
        mut accept: impl FnMut() -> Result<(S, u32), IpcError>,
    ) -> Result<(), String> {
        while !self.controller.is_shutdown_requested() {
            match accept() {
                Ok((mut stream, pid)) => {
                    println!("[daemon] accepted verified peer pid={pid}");
                    let _ = self.serve_stream(&mut stream);
                    let _ = trim_working_set();
                }
                Err(IpcError::PeerRejected(r)) => eprintln!("[daemon] rejected unauthorized peer: {r}"),
                Err(err) => return Err(format!("ipc accept failed: {err}")),
            }
        }
        Ok(())
    }

    /// Runs the hardened Windows Named Pipe IPC loop with exact sibling allowlist & `session.key`.
    #[cfg(windows)]
    pub fn run_named_pipe_loop(&mut self) -> Result<(), String> {
        use crate::ipc::pipe::path_policy::DEFAULT_WIN_PEERS;
        use crate::ipc::pipe::{AllowedPeerPolicy, NamedPipeServer, PipeServerConfig};
        let policy = AllowedPeerPolicy::exact_siblings(DEFAULT_WIN_PEERS)
            .map_err(|e| format!("peer policy init failed: {e}"))?;
        let mut cfg = PipeServerConfig::new(self.session_id.clone(), policy);
        cfg.max_instances = MAX_IPC_WORKERS as u32;
        let mut server = NamedPipeServer::bind(cfg).map_err(|e| format!("failed to bind named pipe: {e}"))?;
        let _key = self.write_session_key(&default_ipc_key_dir())
            .map_err(|e| format!("session key write failed: {e}"))?;
        println!("[daemon] listening on {} (PQ-IPC KMAC256+exact-peer)", server.pipe_name());
        self.run_sync_accept(|| server.accept_verified().map(|(s, p)| (s, p.pid)))
    }

    /// Runs the hardened Linux Unix Domain Socket IPC loop with exact sibling allowlist & `session.key`.
    #[cfg(target_os = "linux")]
    pub fn run_unix_ipc_loop(&mut self) -> Result<(), String> {
        use crate::ipc::unix::peer_cred::DEFAULT_LINUX_PEERS;
        use crate::ipc::unix::{UnixIpcConfig, UnixIpcServer, UnixPeerPolicy};
        let policy = UnixPeerPolicy::exact_siblings(DEFAULT_LINUX_PEERS)
            .map_err(|e| format!("unix peer policy init failed: {e}"))?;
        let cfg = UnixIpcConfig::new(self.session_id.clone(), policy)
            .map_err(|e| format!("unix ipc config failed: {e}"))?;
        let server = UnixIpcServer::bind(cfg).map_err(|e| format!("failed to bind unix socket: {e}"))?;
        let _key = self.write_session_key(&default_ipc_key_dir())
            .map_err(|e| format!("session key write failed: {e}"))?;
        println!("[daemon] listening on {} (PQ-IPC KMAC256+SO_PEERCRED)", server.socket_path().display());
        self.run_sync_accept(|| server.accept_verified().map(|(s, p)| (s, p.pid)))
    }
}

/// Entrypoint invoked by `new_hpw --daemon`.
pub fn run_daemon_cli() -> i32 {
    let ctrl = match DaemonController::open(&default_data_dir(), false) {
        Ok(c) => c, Err(e) => { eprintln!("[daemon] startup error: {e}"); return 1; }
    };
    let mut svc = match DaemonService::new(ctrl, format!("daemon-{}", std::process::id())) {
        Ok(s) => s, Err(e) => { eprintln!("[daemon] entropy error: {e}"); return 1; }
    };
    #[cfg(windows)] let res = svc.run_named_pipe_loop();
    #[cfg(target_os = "linux")] let res = svc.run_unix_ipc_loop();
    #[cfg(all(not(windows), not(target_os = "linux")))]
    let res: Result<(), String> = { let _ = &mut svc; Err("authenticated IPC requires Windows or Linux".into()) };
    if let Err(e) = res { eprintln!("[daemon] stopped with error: {e}"); return 1; }
    0
}
