//! Authenticated Linux Unix Domain Socket (UDS) IPC transport.
//!
//! Enforces `SO_PEERCRED` UID allowlists, `/proc/<pid>/exe` canonical directory
//! checks, mode-`0700`/`0600` anti-hijack socket binding, and full KMAC256 wire
//! parity with the Windows Named Pipe IPC transport.

pub mod abi;
pub mod client;
mod path_util;
pub mod peer_cred;
mod peer_path;
pub mod server;
pub(crate) mod server_fs;

#[cfg(test)]
mod tests;

pub use abi::{
    default_runtime_dir, format_unix_socket_path, sanitize_session_id, validate_unix_socket_path,
    UCred, DEFAULT_DIR_MODE, DEFAULT_SOCKET_MODE, MAX_SESSION_ID_LEN, MAX_UNIX_PATH_BYTES,
    SOL_SOCKET, SO_PEERCRED, UNIX_PATH_MAX, UNIX_SOCKET_PREFIX, UNIX_SOCKET_SUFFIX,
};
pub use peer_cred::{UnixPeerInfo, UnixPeerPolicy, DELETED_EXE_SUFFIX};
pub use server::UnixIpcConfig;

#[cfg(target_os = "linux")]
pub use abi::{current_euid, current_gid, current_uid, set_umask};
#[cfg(target_os = "linux")]
pub use client::UnixIpcClient;
#[cfg(target_os = "linux")]
pub use peer_cred::query_peer_credentials;
#[cfg(target_os = "linux")]
pub use server::UnixIpcServer;
