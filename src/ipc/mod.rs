//! Mutually authenticated IPC subsystem for `new_hpw` (Windows Named Pipes & Linux UDS).
//!
//! Eliminates unauthenticated same-session IPC exposure by enforcing:
//! - Strict length-prefixed framing (1 B ..= 1 MiB)
//! - Depth-bounded compact JSON serialization (depth <= 32)
//! - KMAC256 per-frame authentication with constant-time verify & anti-replay
//! - Mutual KMAC256 / Ed25519 challenge-response handshake
//! - Windows per-session SDDL ACLs, `PIPE_REJECT_REMOTE_CLIENTS`,
//!   `FILE_FLAG_FIRST_PIPE_INSTANCE`, and full caller executable path verification
//! - Linux `SO_PEERCRED` + `/proc/<pid>/exe` verification and `0700`/`0600` UDS ACLs

pub mod commands;
pub mod pipe;
pub mod unix;
pub mod wire;

pub use unix::{UnixIpcConfig, UnixPeerInfo, UnixPeerPolicy};
#[cfg(target_os = "linux")]
pub use unix::{UnixIpcClient, UnixIpcServer};

#[cfg(test)]
mod tests;

use std::fmt;
use std::io;

/// Unified error type for the `new_hpw` IPC subsystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    /// Received or attempted to encode a zero-length frame.
    FrameEmpty,
    /// Frame exceeds the strict 1 MiB cap.
    FrameTooLarge { len: usize, max: usize },
    /// Underlying stream ended before the complete frame arrived.
    UnexpectedEof,
    /// Transport I/O failure.
    Io(String),
    /// Malformed JSON syntax or invalid UTF-8 payload.
    JsonSyntax(String),
    /// JSON nesting depth exceeded `MAX_JSON_DEPTH` (32).
    JsonDepthExceeded { max: usize },
    /// Valid JSON that does not conform to the IPC command/response schema.
    InvalidSchema(String),
    /// MAC or signature verification failed.
    AuthFailed,
    /// Frame sequence number was replayed or out of monotonic order.
    ReplayDetected { seq: u64, min_expected: u64 },
    /// Connecting peer PID or full executable path failed policy verification.
    PeerRejected(String),
    /// Pipe session identifier or pipe path failed validation.
    InvalidPipeName(String),
    /// Win32 or OS API error code.
    OsError { func: &'static str, code: u32 },
    /// Challenge-response handshake failed.
    ChallengeFailed(String),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameEmpty => write!(f, "ipc frame must not be empty"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "ipc frame length {len} exceeds max {max}")
            }
            Self::UnexpectedEof => write!(f, "ipc stream ended unexpectedly"),
            Self::Io(msg) => write!(f, "ipc io error: {msg}"),
            Self::JsonSyntax(msg) => write!(f, "ipc json syntax error: {msg}"),
            Self::JsonDepthExceeded { max } => {
                write!(f, "ipc json nesting depth exceeds {max}")
            }
            Self::InvalidSchema(msg) => write!(f, "ipc schema error: {msg}"),
            Self::AuthFailed => write!(f, "ipc frame authentication failed"),
            Self::ReplayDetected { seq, min_expected } => {
                write!(f, "ipc replay detected: seq {seq} < min {min_expected}")
            }
            Self::PeerRejected(msg) => write!(f, "ipc peer rejected: {msg}"),
            Self::InvalidPipeName(msg) => write!(f, "invalid ipc pipe name: {msg}"),
            Self::OsError { func, code } => {
                write!(f, "ipc os call {func} failed with code {code}")
            }
            Self::ChallengeFailed(msg) => write!(f, "ipc handshake failed: {msg}"),
        }
    }
}

impl std::error::Error for IpcError {}

impl From<io::Error> for IpcError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::UnexpectedEof
        } else {
            Self::Io(err.to_string())
        }
    }
}
