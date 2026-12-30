//! Authenticated IPC client over Windows Named Pipes or [`MemoryPipeEnd`].
//!
//! Signs every outbound command frame with KMAC256 + monotonic sequence numbers
//! and authenticates every inbound response frame in constant time BEFORE JSON parsing.

use std::io::{Read, Write};

use crate::ipc::commands::schema::{IpcCommand, IpcResponse};
use crate::ipc::wire::auth::{open_ipc_frame, seal_ipc_frame, IpcAuthToken};
use crate::ipc::wire::challenge::{client_handshake, HandshakeIdentity};
use crate::ipc::wire::codec::{read_frame, write_frame};
use crate::ipc::IpcError;

use super::memory::MemoryPipeEnd;

#[cfg(windows)]
use core::ptr;
#[cfg(windows)]
use super::{
    win_acl::{format_pipe_name, PIPE_USER_ACCESS_MASK},
    win_stream::WinNamedPipeStream,
};
#[cfg(windows)]
use crate::os::win32::ffi::constants::{FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE, OPEN_EXISTING};
#[cfg(windows)]
const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
#[cfg(windows)]
const SECURITY_ANONYMOUS: u32 = 0x0000_0000;
#[cfg(windows)]
use crate::os::win32::ffi::kernel32::{CreateFileW, OwnedHandle};
#[cfg(windows)]
use crate::os::win32::ffi::types::to_wide_null;

/// Mutually authenticated IPC client operating over any `Read + Write` pipe transport.
#[repr(C, align(64))]
pub struct IpcClient<T: Read + Write> {
    token: IpcAuthToken,
    tx_seq: u64,
    rx_min_seq: u64,
    transport: T,
}

impl<T: Read + Write> IpcClient<T> {
    /// Wraps an already connected transport with a pre-established [`IpcAuthToken`].
    pub fn new(transport: T, token: IpcAuthToken) -> Self {
        Self { token, tx_seq: 1, rx_min_seq: 1, transport }
    }

    /// Runs the mutual KMAC256 + Ed25519 challenge-response handshake over `transport`
    /// and returns an [`IpcClient`] keyed with the fresh per-connection session token.
    pub fn connect_with_handshake(
        mut transport: T,
        id: &HandshakeIdentity<'_>,
        client_nonce: [u8; 32],
    ) -> Result<Self, IpcError> {
        let session_token = client_handshake(&mut transport, id, client_nonce)?;
        Ok(Self::new(transport, session_token))
    }

    /// Sends an authenticated [`IpcCommand`] and returns the verified [`IpcResponse`].
    pub fn call(&mut self, cmd: &IpcCommand) -> Result<IpcResponse, IpcError> {
        let resp_json = self.exchange_authenticated(&cmd.to_json_bytes())?;
        IpcResponse::from_json_bytes(&resp_json)
    }

    /// Seals and sends `body`, reads the reply frame, verifies its KMAC256 tag and
    /// monotonic sequence number in constant time, and returns the verified payload.
    pub fn exchange_authenticated(&mut self, body: &[u8]) -> Result<Vec<u8>, IpcError> {
        let seq = self.tx_seq;
        let next_tx = seq
            .checked_add(1)
            .ok_or(IpcError::ReplayDetected { seq, min_expected: seq })?;
        let sealed = seal_ipc_frame(self.token.as_bytes(), seq, body)?;
        self.tx_seq = next_tx;

        write_frame(&mut self.transport, &sealed)?;
        let raw_resp = read_frame(&mut self.transport)?;
        let (_resp_seq, resp_body) =
            open_ipc_frame(self.token.as_bytes(), &mut self.rx_min_seq, &raw_resp)?;
        Ok(resp_body.to_vec())
    }

    /// Returns the next outbound monotonic sequence number.
    #[inline]
    pub const fn next_tx_seq(&self) -> u64 { self.tx_seq }

    /// Consumes the client and returns the underlying transport.
    pub fn into_inner(self) -> T { self.transport }
}

impl IpcClient<MemoryPipeEnd> {
    /// Connects an authenticated client to an in-memory [`MemoryPipeEnd`].
    pub fn connect_memory(end: MemoryPipeEnd, token: IpcAuthToken) -> Self {
        Self::new(end, token)
    }
}

#[cfg(windows)]
impl IpcClient<WinNamedPipeStream> {
    /// Connects to `\\.\pipe\newhpw-v1-<session_id>` with minimal pipe R/W access
    /// and `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`.
    pub fn connect_named_pipe(session_id: &str, token: IpcAuthToken) -> Result<Self, IpcError> {
        Ok(Self::new(open_named_pipe_client(session_id)?, token))
    }

    /// Connects to `\\.\pipe\newhpw-v1-<session_id>` and performs the mutual
    /// KMAC256 + Ed25519 challenge-response handshake.
    pub fn connect_named_pipe_handshake(
        session_id: &str,
        id: &HandshakeIdentity<'_>,
        client_nonce: [u8; 32],
    ) -> Result<Self, IpcError> {
        Self::connect_with_handshake(open_named_pipe_client(session_id)?, id, client_nonce)
    }
}

#[cfg(windows)]
fn open_named_pipe_client(session_id: &str) -> Result<WinNamedPipeStream, IpcError> {
    let pipe_name = format_pipe_name(session_id)?;
    let wide = to_wide_null(&pipe_name);
    // SAFETY: `wide` is NUL-terminated UTF-16; opens an existing named pipe handle
    // with anonymous SQOS to prevent server impersonation of the client token.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            PIPE_USER_ACCESS_MASK,
            FILE_SHARE_NONE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            ptr::null_mut(),
        )
    };
    // SAFETY: Takes exclusive ownership of the opened client pipe handle.
    let handle = unsafe {
        OwnedHandle::from_raw_or_last_err(raw)
            .map_err(|e| IpcError::OsError { func: "CreateFileW", code: e.code() })?
    };
    Ok(WinNamedPipeStream::new(handle, false))
}
