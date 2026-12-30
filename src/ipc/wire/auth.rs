//! IPC per-frame KMAC256 authentication, constant-time verification, and anti-replay.

use core::fmt;

use crate::crypto::hash::kmac256_32;
use crate::lowlevel::ct::compare::ct_eq_32;
use crate::lowlevel::memory::zeroize::zeroize_slice;

use crate::ipc::wire::codec::MAX_FRAME_LEN;
use crate::ipc::IpcError;

/// Domain separation customization string for per-frame IPC MACs.
pub const IPC_FRAME_CUSTOM: &[u8] = b"newhpw-ipc-v1-frame";
/// Domain separation customization string for client-to-server IPC frame MACs.
pub const IPC_FRAME_C2S_CUSTOM: &[u8] = b"newhpw-ipc-v1-frame-c2s";
/// Domain separation customization string for server-to-client IPC frame MACs.
pub const IPC_FRAME_S2C_CUSTOM: &[u8] = b"newhpw-ipc-v1-frame-s2c";
/// Domain separation customization string for IPC session key derivation.
pub const IPC_SESSION_CUSTOM: &[u8] = b"newhpw-ipc-v1-session";
/// Authenticated frame header size: `u64 BE seq` (8) + `KMAC256-32 tag` (32).
pub const AUTH_HEADER_LEN: usize = 40;

const STACK_MAC_BUF_LEN: usize = 520;

/// 256-bit IPC authentication token that zeroizes itself on `Drop`.
pub struct IpcAuthToken(pub [u8; 32]);

impl IpcAuthToken {
    /// Constructs a token from raw 32-byte secret key material.
    #[inline]
    pub const fn new(bytes: [u8; 32]) -> Self { Self(bytes) }

    /// Constructs a token from a byte slice, rejecting lengths != 32.
    pub fn from_slice(src: &[u8]) -> Result<Self, IpcError> {
        if src.len() != 32 {
            return Err(IpcError::AuthFailed);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(src);
        Ok(Self(key))
    }

    /// Borrows the underlying 32-byte key material.
    #[inline] pub const fn as_bytes(&self) -> &[u8; 32] { &self.0 }

    /// Derives a fresh per-connection session token from client & server nonces.
    pub fn derive_session_key(&self, client_nonce: &[u8; 32], server_nonce: &[u8; 32]) -> Self {
        let mut nonces = [0u8; 64];
        nonces[..32].copy_from_slice(client_nonce);
        nonces[32..].copy_from_slice(server_nonce);
        let derived = kmac256_32(&self.0, IPC_SESSION_CUSTOM, &nonces);
        zeroize_slice(&mut nonces);
        Self(derived)
    }
}

impl Clone for IpcAuthToken { fn clone(&self) -> Self { Self(self.0) } }
impl Drop for IpcAuthToken { fn drop(&mut self) { zeroize_slice(&mut self.0); } }
impl fmt::Debug for IpcAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("IpcAuthToken([REDACTED])") }
}

/// Computes the 32-byte KMAC256 authentication tag over `seq (u64 BE) || body`.
pub fn sign_ipc_frame(key: &[u8; 32], seq: u64, body: &[u8]) -> [u8; 32] {
    sign_ipc_frame_with_custom(key, IPC_FRAME_CUSTOM, seq, body)
}

/// Computes a direction-separated per-frame KMAC256 tag (`is_c2s`: client->server vs server->client).
pub fn sign_ipc_frame_dir(key: &[u8; 32], is_c2s: bool, seq: u64, body: &[u8]) -> [u8; 32] {
    let custom = if is_c2s { IPC_FRAME_C2S_CUSTOM } else { IPC_FRAME_S2C_CUSTOM };
    sign_ipc_frame_with_custom(key, custom, seq, body)
}

fn sign_ipc_frame_with_custom(key: &[u8; 32], custom: &[u8], seq: u64, body: &[u8]) -> [u8; 32] {
    let seq_bytes = seq.to_be_bytes();
    let total = 8usize.saturating_add(body.len());
    if total <= STACK_MAC_BUF_LEN {
        let mut stack = [0u8; STACK_MAC_BUF_LEN];
        stack[..8].copy_from_slice(&seq_bytes);
        stack[8..total].copy_from_slice(body);
        let tag = kmac256_32(key, custom, &stack[..total]);
        zeroize_slice(&mut stack[..total]);
        tag
    } else {
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&seq_bytes);
        buf.extend_from_slice(body);
        let tag = kmac256_32(key, custom, &buf);
        zeroize_slice(&mut buf);
        tag
    }
}

/// Verifies a KMAC256 frame tag in constant time and enforces monotonic `seq >= min_seq`.
pub fn verify_ipc_frame(
    key: &[u8; 32],
    seq: u64,
    min_seq: u64,
    body: &[u8],
    tag: &[u8; 32],
) -> Result<(), IpcError> {
    let expected = sign_ipc_frame(key, seq, body);
    if !ct_eq_32(&expected, tag) {
        return Err(IpcError::AuthFailed);
    }
    if seq < min_seq {
        return Err(IpcError::ReplayDetected { seq, min_expected: min_seq });
    }
    Ok(())
}

/// Seals `body` into an authenticated wire payload `[seq: u64 BE][tag: 32 B][body]`.
pub fn seal_ipc_frame(key: &[u8; 32], seq: u64, body: &[u8]) -> Result<Vec<u8>, IpcError> {
    let total = AUTH_HEADER_LEN.saturating_add(body.len());
    if total > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge { len: total, max: MAX_FRAME_LEN });
    }
    let tag = sign_ipc_frame(key, seq, body);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&tag);
    out.extend_from_slice(body);
    Ok(out)
}

/// Authenticates and opens `[seq][tag][body]`, advancing `next_min_seq` ONLY after checks succeed.
pub fn open_ipc_frame<'a>(
    key: &[u8; 32], next_min_seq: &mut u64, frame: &'a [u8],
) -> Result<(u64, &'a [u8]), IpcError> {
    if frame.len() < AUTH_HEADER_LEN { return Err(IpcError::AuthFailed); }
    let seq = u64::from_be_bytes([frame[0], frame[1], frame[2], frame[3], frame[4], frame[5], frame[6], frame[7]]);
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&frame[8..40]);
    let body = &frame[40..];
    verify_ipc_frame(key, seq, *next_min_seq, body, &tag)?;
    *next_min_seq = seq.checked_add(1).ok_or(IpcError::ReplayDetected { seq, min_expected: *next_min_seq })?;
    Ok((seq, body))
}
