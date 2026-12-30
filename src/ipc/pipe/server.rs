//! Hardened Windows Named Pipe server + in-memory channel re-export.
//!
//! Enforces `\\.\pipe\newhpw-v1-<session>`, `PIPE_REJECT_REMOTE_CLIENTS`,
//! `FILE_FLAG_FIRST_PIPE_INSTANCE` (anti-squatting), per-session protected SDDL
//! ACLs, and immediate caller PID + full executable path verification.

pub use super::memory::{MemoryPipeChannel, MemoryPipeEnd};
pub use super::peer_verify::{AllowedPeerPolicy, PeerInfo};
pub use super::win_acl::format_pipe_name;

use crate::ipc::IpcError;

#[cfg(windows)]
use core::ptr;
#[cfg(windows)]
use super::{peer_verify::verify_pipe_client, win_acl::build_pipe_security_descriptor, win_stream::WinNamedPipeStream};
#[cfg(windows)]
use crate::os::win32::ffi::advapi32::SecurityDescriptor;
#[cfg(windows)]
use crate::os::win32::ffi::constants::{
    ERROR_PIPE_CONNECTED, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
#[cfg(windows)]
use crate::os::win32::ffi::kernel32::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, OwnedHandle,
};
#[cfg(windows)]
use crate::os::win32::ffi::types::{to_wide_null, DWORD};
#[cfg(windows)]
use crate::os::win32::Win32Error;

/// Configuration for [`NamedPipeServer`].
#[derive(Debug, Clone)]
pub struct PipeServerConfig {
    pub session_id: String,
    pub peer_policy: AllowedPeerPolicy,
    pub max_instances: u32,
    pub in_buffer_bytes: u32,
    pub out_buffer_bytes: u32,
}

impl PipeServerConfig {
    /// Creates a hardened default config for `session_id` and `peer_policy`.
    pub fn new(session_id: impl Into<String>, peer_policy: AllowedPeerPolicy) -> Self {
        Self { session_id: session_id.into(), peer_policy, max_instances: 8, in_buffer_bytes: 65_536, out_buffer_bytes: 65_536 }
    }
    /// Returns the validated `\\.\pipe\newhpw-v1-<session>` Win32 path.
    pub fn pipe_path(&self) -> Result<String, IpcError> { format_pipe_name(&self.session_id) }
}

/// Hardened Windows Named Pipe listener with per-session SDDL and peer path verification.
#[cfg(windows)]
pub struct NamedPipeServer {
    config: PipeServerConfig,
    pipe_name: String,
    pipe_wide: Vec<u16>,
    sd: SecurityDescriptor,
    pending: Option<OwnedHandle>,
    first_created: bool,
}

#[cfg(windows)]
impl NamedPipeServer {
    /// Binds the first exclusive pipe instance using `FILE_FLAG_FIRST_PIPE_INSTANCE`,
    /// `PIPE_REJECT_REMOTE_CLIENTS`, and a per-session protected SDDL DACL.
    pub fn bind(config: PipeServerConfig) -> Result<Self, IpcError> {
        let pipe_name = config.pipe_path()?;
        let pipe_wide = to_wide_null(&pipe_name);
        let sd = build_pipe_security_descriptor()?;
        let mut srv = Self { config, pipe_name, pipe_wide, sd, pending: None, first_created: false };
        srv.pending = Some(srv.create_instance(true)?);
        srv.first_created = true;
        Ok(srv)
    }

    /// Returns the full Win32 pipe path (`\\.\pipe\newhpw-v1-<session>`).
    #[inline]
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Accepts one local client, verifies its PID and full executable path,
    /// and immediately disconnects unauthorized peers before reading any bytes.
    pub fn accept_verified(&mut self) -> Result<(WinNamedPipeStream, PeerInfo), IpcError> {
        let handle = match self.pending.take() {
            Some(h) => h,
            None => self.create_instance(!self.first_created)?,
        };
        // SAFETY: `handle` is an unconnected server pipe instance.
        if unsafe { ConnectNamedPipe(handle.as_raw(), ptr::null_mut()) } == 0 {
            let code = Win32Error::last_error().code();
            if code != ERROR_PIPE_CONNECTED {
                // SAFETY: Disconnect and drop broken instance instead of re-queuing it.
                unsafe { let _ = DisconnectNamedPipe(handle.as_raw()); }
                drop(handle);
                return Err(IpcError::OsError { func: "ConnectNamedPipe", code });
            }
        }
        // SAFETY: `handle` is a live connected server pipe instance owned by this function.
        match unsafe { verify_pipe_client(handle.as_raw(), &self.config.peer_policy) } {
            Ok(peer) => {
                if self.pending.is_none() {
                    self.pending = self.create_instance(false).ok();
                }
                Ok((WinNamedPipeStream::new(handle, true), peer))
            }
            Err(reject) => {
                // SAFETY: Immediately disconnect unauthorized peer before reading.
                let disconnected = unsafe { DisconnectNamedPipe(handle.as_raw()) } != 0;
                if disconnected && self.pending.is_none() {
                    self.pending = Some(handle);
                }
                Err(reject)
            }
        }
    }

    fn create_instance(&self, first_instance: bool) -> Result<OwnedHandle, IpcError> {
        let mut open_mode: DWORD = PIPE_ACCESS_DUPLEX;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode: DWORD =
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let sa = self.sd.security_attributes(false);
        // SAFETY: `pipe_wide` is NUL-terminated UTF-16; `sa` borrows live `self.sd`.
        let raw = unsafe {
            CreateNamedPipeW(
                self.pipe_wide.as_ptr(), open_mode, pipe_mode,
                self.config.max_instances.clamp(1, 255),
                self.config.out_buffer_bytes, self.config.in_buffer_bytes, 5_000, &sa,
            )
        };
        // SAFETY: Takes exclusive ownership of freshly created pipe handle.
        unsafe {
            OwnedHandle::from_raw_or_last_err(raw)
                .map_err(|e| IpcError::OsError { func: "CreateNamedPipeW", code: e.code() })
        }
    }
}
