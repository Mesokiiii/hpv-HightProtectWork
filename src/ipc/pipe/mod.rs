//! Named Pipe transport, peer executable verification, SDDL ACLs, and in-memory channel.

pub mod client;
pub mod memory;
pub mod path_policy;
pub mod peer_verify;
pub mod server;
pub mod win_acl;
pub mod win_stream;

pub use client::IpcClient;
pub use memory::{MemoryPipeChannel, MemoryPipeEnd};
pub use peer_verify::{normalize_win_path, AllowedPeerPolicy, PeerInfo};
pub use server::PipeServerConfig;
pub use win_acl::{format_pipe_name, PIPE_PREFIX};

#[cfg(windows)]
pub use peer_verify::{query_pid_executable_path, verify_pid_peer, verify_pipe_client};
#[cfg(windows)]
pub use server::NamedPipeServer;
#[cfg(windows)]
pub use win_acl::{build_per_session_sddl, build_pipe_security_descriptor};
#[cfg(windows)]
pub use win_stream::WinNamedPipeStream;
