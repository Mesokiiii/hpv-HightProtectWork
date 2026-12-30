//! Authenticated Linux Unix Domain Socket IPC client with KMAC256 wire parity.
//!
//! Wraps [`IpcClient<UnixStream>`] so every frame uses the exact same length-prefixed
//! codec, KMAC256 constant-time MAC, monotonic anti-replay counter, and optional
//! Ed25519 challenge-response handshake as the Windows Named Pipe client.

#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
use crate::ipc::commands::schema::{IpcCommand, IpcResponse};
#[cfg(target_os = "linux")]
use crate::ipc::pipe::IpcClient;
#[cfg(target_os = "linux")]
use crate::ipc::wire::auth::IpcAuthToken;
#[cfg(target_os = "linux")]
use crate::ipc::wire::challenge::HandshakeIdentity;
#[cfg(target_os = "linux")]
use crate::ipc::IpcError;

#[cfg(target_os = "linux")]
use super::abi::{
    current_euid, default_runtime_dir, format_unix_socket_path, validate_unix_socket_path,
};
#[cfg(target_os = "linux")]
use super::peer_cred::{query_peer_credentials, UnixPeerInfo, UnixPeerPolicy};
#[cfg(target_os = "linux")]
use super::server_fs::{is_shared_root, set_stream_timeouts};

/// Mutually authenticated Linux UDS IPC client sharing KMAC256 wire parity with Windows.
#[cfg(target_os = "linux")]
#[repr(C, align(64))]
pub struct UnixIpcClient {
    inner: IpcClient<UnixStream>,
}

#[cfg(target_os = "linux")]
impl UnixIpcClient {
    /// Connects to the Unix Domain Socket at `socket_path` with a pre-shared [`IpcAuthToken`].
    pub fn connect(
        socket_path: impl AsRef<Path>,
        token: IpcAuthToken,
    ) -> Result<Self, IpcError> {
        let stream = open_unix_stream(socket_path.as_ref())?;
        Ok(Self { inner: IpcClient::new(stream, token) })
    }

    /// Connects to `socket_path` and verifies the listening daemon's `SO_PEERCRED` + exe policy.
    pub fn connect_verified(
        socket_path: impl AsRef<Path>,
        token: IpcAuthToken,
        policy: &UnixPeerPolicy,
    ) -> Result<(Self, UnixPeerInfo), IpcError> {
        let stream = open_unix_stream(socket_path.as_ref())?;
        let peer = query_peer_credentials(stream.as_raw_fd())?;
        policy.verify_peer(&peer)?;
        Ok((Self { inner: IpcClient::new(stream, token) }, peer))
    }

    /// Connects to the default runtime socket for `session_id` with `token`.
    pub fn connect_session(session_id: &str, token: IpcAuthToken) -> Result<Self, IpcError> {
        let path = format_unix_socket_path(&default_runtime_dir(), session_id)?;
        Self::connect(path, token)
    }

    /// Connects to `socket_path` and performs the mutual KMAC256 + Ed25519 handshake.
    pub fn connect_with_handshake(
        socket_path: impl AsRef<Path>,
        id: &HandshakeIdentity<'_>,
        client_nonce: [u8; 32],
    ) -> Result<Self, IpcError> {
        let stream = open_unix_stream(socket_path.as_ref())?;
        let inner = IpcClient::connect_with_handshake(stream, id, client_nonce)?;
        Ok(Self { inner })
    }

    /// Connects to the default runtime socket for `session_id` with mutual handshake.
    pub fn connect_session_handshake(
        session_id: &str,
        id: &HandshakeIdentity<'_>,
        client_nonce: [u8; 32],
    ) -> Result<Self, IpcError> {
        let path = format_unix_socket_path(&default_runtime_dir(), session_id)?;
        Self::connect_with_handshake(path, id, client_nonce)
    }

    /// Sends a KMAC256-authenticated [`IpcCommand`] and returns the verified [`IpcResponse`].
    pub fn send_command(&mut self, cmd: &IpcCommand) -> Result<IpcResponse, IpcError> {
        self.inner.call(cmd)
    }

    /// Alias of [`Self::send_command`] matching Windows [`IpcClient::call`].
    #[inline]
    pub fn call(&mut self, cmd: &IpcCommand) -> Result<IpcResponse, IpcError> {
        self.inner.call(cmd)
    }

    /// Seals and exchanges a raw authenticated payload frame with anti-replay verification.
    pub fn exchange_authenticated(&mut self, body: &[u8]) -> Result<Vec<u8>, IpcError> {
        self.inner.exchange_authenticated(body)
    }

    /// Returns the next outbound monotonic sequence number.
    #[inline]
    pub const fn next_tx_seq(&self) -> u64 {
        self.inner.next_tx_seq()
    }

    /// Consumes the client and returns the underlying [`UnixStream`].
    pub fn into_inner(self) -> UnixStream {
        self.inner.into_inner()
    }
}

#[cfg(target_os = "linux")]
fn open_unix_stream(path: &Path) -> Result<UnixStream, IpcError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let _ = validate_unix_socket_path(path)?;
    let euid = current_euid();
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let pmeta = std::fs::symlink_metadata(parent)?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return Err(IpcError::InvalidPipeName("socket parent dir must not be a symlink".into()));
        }
        if !is_shared_root(parent) && pmeta.uid() != euid && pmeta.uid() != 0 {
            return Err(IpcError::PeerRejected("socket parent dir owner rejected".into()));
        }
    }
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(IpcError::InvalidPipeName("target path is not a regular unix socket".into()));
    }
    if meta.uid() != euid && meta.uid() != 0 {
        return Err(IpcError::PeerRejected("unix socket owner rejected".into()));
    }
    let stream = UnixStream::connect(path)?;
    set_stream_timeouts(&stream)?;
    Ok(stream)
}
