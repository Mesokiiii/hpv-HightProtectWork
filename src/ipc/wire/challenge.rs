//! Mutual KMAC256 + Ed25519 challenge-response handshake for IPC sessions.
//!
//! Binds both parties' 32-byte nonces with a KMAC256 proof (proving PSK
//! knowledge) AND an Ed25519 signature (proving asymmetric peer identity),
//! then derives a fresh per-connection [`IpcAuthToken`].

use std::io::{Read, Write};

use crate::crypto::hash::kmac256_32;
use crate::crypto::signatures::ed25519::{Ed25519Public, Ed25519Secret, Ed25519Sig};
use crate::lowlevel::ct::compare::ct_eq_32;

use crate::ipc::wire::auth::IpcAuthToken;
use crate::ipc::wire::codec::{read_frame, write_frame};
use crate::ipc::IpcError;

const TRANSCRIPT_DOMAIN: &[u8; 23] = b"newhpw-ipc-v1-handshake";
const SERVER_AUTH_CUSTOM: &[u8] = b"newhpw-ipc-v1-srv-auth";
const CLIENT_AUTH_CUSTOM: &[u8] = b"newhpw-ipc-v1-cli-auth";

/// Mutual authentication credentials used during the IPC handshake.
pub struct HandshakeIdentity<'a> {
    pub psk: &'a IpcAuthToken,
    pub local_sk: &'a Ed25519Secret,
    pub peer_pk: &'a Ed25519Public,
}

/// Runs the client side of the 3-message mutual KMAC256 + Ed25519 handshake,
/// returning the freshly derived per-connection [`IpcAuthToken`].
pub fn client_handshake(
    stream: &mut (impl Read + Write),
    id: &HandshakeIdentity<'_>,
    client_nonce: [u8; 32],
) -> Result<IpcAuthToken, IpcError> {
    if is_zero_nonce(&client_nonce) {
        return Err(IpcError::ChallengeFailed("client nonce must not be all zeros".into()));
    }
    // Message 1: ClientHello = [client_nonce: 32]
    write_frame(stream, &client_nonce)?;

    // Message 2: ServerChallenge = [server_nonce: 32][server_mac: 32][server_sig: 64]
    let srv_msg = read_frame(stream)?;
    if srv_msg.len() != 128 {
        return Err(IpcError::ChallengeFailed("invalid server challenge length".into()));
    }
    let server_nonce = copy_32(&srv_msg[0..32]);
    validate_nonce_pair(&client_nonce, &server_nonce)?;
    let server_mac = copy_32(&srv_msg[32..64]);
    let server_sig = Ed25519Sig(copy_64(&srv_msg[64..128]));

    let srv_tx = build_role_transcript(b"srv", &client_nonce, &server_nonce);
    let expected_mac = kmac256_32(id.psk.as_bytes(), SERVER_AUTH_CUSTOM, &srv_tx);
    if !ct_eq_32(&expected_mac, &server_mac) {
        return Err(IpcError::ChallengeFailed("server KMAC256 proof failed".into()));
    }
    if !id.peer_pk.verify(&srv_tx, &server_sig) {
        return Err(IpcError::ChallengeFailed("server Ed25519 signature failed".into()));
    }

    // Message 3: ClientAuth = [client_mac: 32][client_sig: 64]
    let cli_tx = build_role_transcript(b"cli", &client_nonce, &server_nonce);
    let client_mac = kmac256_32(id.psk.as_bytes(), CLIENT_AUTH_CUSTOM, &cli_tx);
    let client_sig = id.local_sk.sign(&cli_tx);
    let mut cli_msg = [0u8; 96];
    cli_msg[..32].copy_from_slice(&client_mac);
    cli_msg[32..].copy_from_slice(client_sig.as_bytes());
    write_frame(stream, &cli_msg)?;

    Ok(id.psk.derive_session_key(&client_nonce, &server_nonce))
}

/// Runs the server side of the 3-message mutual KMAC256 + Ed25519 handshake,
/// returning the freshly derived per-connection [`IpcAuthToken`].
pub fn server_handshake(
    stream: &mut (impl Read + Write),
    id: &HandshakeIdentity<'_>,
    server_nonce: [u8; 32],
) -> Result<IpcAuthToken, IpcError> {
    if is_zero_nonce(&server_nonce) {
        return Err(IpcError::ChallengeFailed("server nonce must not be all zeros".into()));
    }
    // Message 1: ClientHello = [client_nonce: 32]
    let cli_hello = read_frame(stream)?;
    if cli_hello.len() != 32 {
        return Err(IpcError::ChallengeFailed("invalid client hello length".into()));
    }
    let client_nonce = copy_32(&cli_hello);
    validate_nonce_pair(&client_nonce, &server_nonce)?;

    // Message 2: ServerChallenge = [server_nonce: 32][server_mac: 32][server_sig: 64]
    let srv_tx = build_role_transcript(b"srv", &client_nonce, &server_nonce);
    let server_mac = kmac256_32(id.psk.as_bytes(), SERVER_AUTH_CUSTOM, &srv_tx);
    let server_sig = id.local_sk.sign(&srv_tx);
    let mut srv_msg = [0u8; 128];
    srv_msg[0..32].copy_from_slice(&server_nonce);
    srv_msg[32..64].copy_from_slice(&server_mac);
    srv_msg[64..128].copy_from_slice(server_sig.as_bytes());
    write_frame(stream, &srv_msg)?;

    // Message 3: ClientAuth = [client_mac: 32][client_sig: 64]
    let cli_auth = read_frame(stream)?;
    if cli_auth.len() != 96 {
        return Err(IpcError::ChallengeFailed("invalid client auth length".into()));
    }
    let client_mac = copy_32(&cli_auth[0..32]);
    let client_sig = Ed25519Sig(copy_64(&cli_auth[32..96]));

    let cli_tx = build_role_transcript(b"cli", &client_nonce, &server_nonce);
    let expected_mac = kmac256_32(id.psk.as_bytes(), CLIENT_AUTH_CUSTOM, &cli_tx);
    if !ct_eq_32(&expected_mac, &client_mac) {
        return Err(IpcError::ChallengeFailed("client KMAC256 proof failed".into()));
    }
    if !id.peer_pk.verify(&cli_tx, &client_sig) {
        return Err(IpcError::ChallengeFailed("client Ed25519 signature failed".into()));
    }

    Ok(id.psk.derive_session_key(&client_nonce, &server_nonce))
}

#[inline]
fn is_zero_nonce(n: &[u8; 32]) -> bool { ct_eq_32(n, &[0u8; 32]) }

#[inline]
fn validate_nonce_pair(client_nonce: &[u8; 32], server_nonce: &[u8; 32]) -> Result<(), IpcError> {
    if is_zero_nonce(client_nonce) || is_zero_nonce(server_nonce) {
        return Err(IpcError::ChallengeFailed("all-zero handshake nonce rejected".into()));
    }
    if ct_eq_32(client_nonce, server_nonce) {
        return Err(IpcError::ChallengeFailed("client and server nonces must differ".into()));
    }
    Ok(())
}

#[inline]
fn build_role_transcript(role: &[u8; 3], client_nonce: &[u8; 32], server_nonce: &[u8; 32]) -> [u8; 90] {
    let mut out = [0u8; 90];
    out[0..23].copy_from_slice(TRANSCRIPT_DOMAIN);
    out[23..26].copy_from_slice(role);
    out[26..58].copy_from_slice(client_nonce);
    out[58..90].copy_from_slice(server_nonce);
    out
}

#[inline]
fn copy_32(src: &[u8]) -> [u8; 32] { let mut out = [0u8; 32]; out.copy_from_slice(src); out }

#[inline]
fn copy_64(src: &[u8]) -> [u8; 64] { let mut out = [0u8; 64]; out.copy_from_slice(src); out }
