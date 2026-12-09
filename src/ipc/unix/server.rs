//! Hardened Linux Unix Domain Socket listener with anti-hijack bind and peer verification.
//!
//! Creates the parent runtime directory with mode `0700`, refuses to unlink live
//! sockets or non-socket files, binds with mode `0600`, and verifies `SO_PEERCRED`
//! plus `/proc/<pid>/exe` BEFORE returning any accepted stream.

use std::path::{Path, PathBuf};

use crate::ipc::IpcError;

use super::abi::{
    default_runtime_dir, format_unix_socket_path, sanitize_session_id, validate_unix_socket_path,
    DEFAULT_SOCKET_MODE,
};
use super::peer_cred::UnixPeerPolicy;

#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(target_os = "linux")]
use super::abi::chmod_path;
#[cfg(target_os = "linux")]
use super::peer_cred::{query_peer_credentials, UnixPeerInfo};
#[cfg(target_os = "linux")]
use super::server_fs::{cleanup_stale_socket, prepare_parent_dir};

/// Configuration for [`UnixIpcServer`].
#[derive(Debug, Clone)]
pub struct UnixIpcConfig {
    pub session_id: String,
    pub socket_path: PathBuf,
    pub policy: UnixPeerPolicy,
    pub socket_mode: u32,
}

impl UnixIpcConfig {
    /// Creates a hardened default config under [`default_runtime_dir`] with mode `0600`.
    pub fn new(session_id: impl Into<String>, policy: UnixPeerPolicy) -> Result<Self, IpcError> {
        let runtime_dir = default_runtime_dir();
        Self::with_runtime_dir(&runtime_dir, session_id, policy)
    }

    /// Creates a hardened config placing the socket inside `runtime_dir` with mode `0600`.
    pub fn with_runtime_dir(
        runtime_dir: &Path,
        session_id: impl Into<String>,
        policy: UnixPeerPolicy,
    ) -> Result<Self, IpcError> {
        let sid = session_id.into();
        let socket_path = format_unix_socket_path(runtime_dir, &sid)?;
        Ok(Self {
            session_id: sid,
            socket_path,
            policy,
            socket_mode: DEFAULT_SOCKET_MODE,
        })
    }

    /// Creates a config with an explicit validated socket path and default mode `0600`.
    pub fn with_socket_path(
        session_id: impl Into<String>,
        socket_path: PathBuf,
        policy: UnixPeerPolicy,
    ) -> Result<Self, IpcError> {
        let sid = session_id.into();
        let _ = sanitize_session_id(&sid)?;
        let _ = validate_unix_socket_path(&socket_path)?;
        Ok(Self {
            session_id: sid,
            socket_path,
            policy,
            socket_mode: DEFAULT_SOCKET_MODE,
        })
    }
}

/// Authenticated Linux Unix Domain Socket listener enforcing `SO_PEERCRED` and `0600` ACLs.
#[cfg(target_os = "linux")]
pub struct UnixIpcServer {
    listener: UnixListener,
    config: UnixIpcConfig,
}

#[cfg(target_os = "linux")]
impl UnixIpcServer {
    /// Prepares the `0700` runtime directory, safely cleans a stale socket without
    /// hijacking any live daemon, binds the listener, and locks permissions to `socket_mode`.
    pub fn bind(config: UnixIpcConfig) -> Result<Self, IpcError> {
        let _ = sanitize_session_id(&config.session_id)?;
        let _ = validate_unix_socket_path(&config.socket_path)?;
        prepare_parent_dir(&config.socket_path)?;
        cleanup_stale_socket(&config.socket_path)?;

        let listener = UnixListener::bind(&config.socket_path)?;
        if let Err(err) = chmod_path(&config.socket_path, config.socket_mode & 0o777) {
            let _ = std::fs::remove_file(&config.socket_path);
            return Err(err);
        }
        Ok(Self { listener, config })
    }

    /// Returns the filesystem path of the bound Unix Domain Socket.
    #[inline]
    pub fn socket_path(&self) -> &Path {
        &self.config.socket_path
    }

    /// Returns the validated session identifier.
    #[inline]
    pub fn session_id(&self) -> &str {
        &self.config.session_id
    }

    /// Returns the active [`UnixPeerPolicy`].
    #[inline]
    pub fn policy(&self) -> &UnixPeerPolicy {
        &self.config.policy
    }

    /// Accepts one local peer, queries `SO_PEERCRED` + `/proc/<pid>/exe`, and enforces
    /// `UnixPeerPolicy::verify_peer` BEFORE returning the stream.
    pub fn accept_verified(&self) -> Result<(UnixStream, UnixPeerInfo), IpcError> {
        let (stream, _addr) = self.listener.accept()?;
        let peer = query_peer_credentials(stream.as_raw_fd())?;
        if let Err(reject) = self.config.policy.verify_peer(&peer) {
            drop(stream);
            return Err(reject);
        }
        Ok((stream, peer))
    }
}

#[cfg(target_os = "linux")]
impl Drop for UnixIpcServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.config.socket_path);
    }
}
