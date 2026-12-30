//! Authenticated IPC command dispatcher and [`CommandHandler`] trait.
//!
//! Security invariant: EVERY inbound frame undergoes constant-time KMAC256
//! verification and anti-replay sequence validation BEFORE any UTF-8 decoding
//! or JSON parsing occurs.

use std::io::{Read, Write};

use crate::ipc::commands::schema::{IpcCommand, IpcResponse};
use crate::ipc::wire::auth::{open_ipc_frame, seal_ipc_frame, IpcAuthToken};
use crate::ipc::wire::challenge::{server_handshake, HandshakeIdentity};
use crate::ipc::wire::codec::{read_frame, write_frame};
use crate::ipc::IpcError;

/// Daemon-side handler invoked only for authenticated, non-replayed IPC commands.
pub trait CommandHandler {
    /// Processes a verified [`IpcCommand`] and returns a typed [`IpcResponse`].
    fn handle(&mut self, cmd: IpcCommand) -> IpcResponse;
}

/// Cache-line-aligned authenticated server-side command dispatcher.
#[repr(C, align(64))]
pub struct AuthenticatedDispatcher {
    token: IpcAuthToken,
    rx_min_seq: u64,
    tx_seq: u64,
}

impl AuthenticatedDispatcher {
    /// Creates a dispatcher initialized with a pre-established [`IpcAuthToken`].
    pub fn new(token: IpcAuthToken) -> Self {
        Self {
            token,
            rx_min_seq: 1,
            tx_seq: 1,
        }
    }

    /// Performs the server side of the mutual KMAC256 + Ed25519 handshake on `stream`
    /// and returns a dispatcher keyed with the freshly derived session token.
    pub fn accept_with_handshake(
        stream: &mut (impl Read + Write),
        id: &HandshakeIdentity<'_>,
        server_nonce: [u8; 32],
    ) -> Result<Self, IpcError> {
        let session_token = server_handshake(stream, id, server_nonce)?;
        Ok(Self::new(session_token))
    }

    /// Authenticates `raw_auth_frame`, rejects forged/replayed frames before JSON parsing,
    /// executes `handler`, and seals a reply. Returns `Ok((None, error_reply))` on recoverable
    /// schema/JSON errors so callers can keep the authenticated session alive.
    pub fn dispatch_frame_recoverable(
        &mut self,
        raw_auth_frame: &[u8],
        handler: &mut impl CommandHandler,
    ) -> Result<(Option<IpcCommand>, Vec<u8>), IpcError> {
        // Gate 1: Constant-time KMAC256 + anti-replay BEFORE any JSON parsing!
        let (_seq, body) =
            open_ipc_frame(self.token.as_bytes(), &mut self.rx_min_seq, raw_auth_frame)?;
        // Gate 2: Depth-bounded JSON parse & strict schema validation (recoverable error reply).
        let (cmd, resp) = match IpcCommand::from_json_bytes(body) {
            Ok(cmd) => (Some(cmd.clone()), handler.handle(cmd)),
            Err(err @ (IpcError::InvalidSchema(_) | IpcError::JsonSyntax(_) | IpcError::JsonDepthExceeded { .. })) => {
                (None, IpcResponse::Error { code: 400, message: err.to_string() })
            }
            Err(err) => return Err(err),
        };
        let sealed = self.seal_reply(&resp)?;
        Ok((cmd, sealed))
    }

    /// Authenticates `raw_auth_frame`, rejects forged or replayed frames BEFORE
    /// JSON parsing, dispatches the command to `handler`, and returns a sealed reply.
    pub fn dispatch_frame(
        &mut self,
        raw_auth_frame: &[u8],
        handler: &mut impl CommandHandler,
    ) -> Result<(IpcCommand, Vec<u8>), IpcError> {
        let (_seq, body) =
            open_ipc_frame(self.token.as_bytes(), &mut self.rx_min_seq, raw_auth_frame)?;
        let cmd = IpcCommand::from_json_bytes(body)?;
        let sealed = self.seal_reply(&handler.handle(cmd.clone()))?;
        Ok((cmd, sealed))
    }

    fn seal_reply(&mut self, resp: &IpcResponse) -> Result<Vec<u8>, IpcError> {
        let resp_json = resp.to_json_bytes();
        let tx_seq = self.tx_seq;
        let next_tx = tx_seq
            .checked_add(1)
            .ok_or(IpcError::ReplayDetected { seq: tx_seq, min_expected: tx_seq })?;
        let sealed = seal_ipc_frame(self.token.as_bytes(), tx_seq, &resp_json)?;
        self.tx_seq = next_tx;
        Ok(sealed)
    }

    /// Reads one length-prefixed frame from `stream`, authenticates & dispatches it,
    /// writes the authenticated reply frame, and returns the executed [`IpcCommand`].
    pub fn serve_one(
        &mut self,
        stream: &mut (impl Read + Write),
        handler: &mut impl CommandHandler,
    ) -> Result<IpcCommand, IpcError> {
        let raw_frame = read_frame(stream)?;
        let (cmd, sealed_reply) = self.dispatch_frame(&raw_frame, handler)?;
        write_frame(stream, &sealed_reply)?;
        Ok(cmd)
    }

    /// Serves authenticated commands on `stream` until [`IpcCommand::Shutdown`] or EOF.
    /// Keeps the session open on recoverable `InvalidSchema`/JSON errors, dropping only
    /// on authentication, replay, framing, or transport failures.
    pub fn serve_loop(
        &mut self,
        stream: &mut (impl Read + Write),
        handler: &mut impl CommandHandler,
    ) -> Result<(), IpcError> {
        loop {
            let raw_frame = match read_frame(stream) {
                Ok(f) => f,
                Err(IpcError::UnexpectedEof) => return Ok(()),
                Err(err) => return Err(err),
            };
            let (cmd, sealed_reply) = self.dispatch_frame_recoverable(&raw_frame, handler)?;
            write_frame(stream, &sealed_reply)?;
            if matches!(cmd, Some(IpcCommand::Shutdown)) {
                return Ok(());
            }
        }
    }

    /// Returns the lowest inbound sequence number that will be accepted next.
    #[inline]
    pub const fn rx_min_seq(&self) -> u64 {
        self.rx_min_seq
    }
}
