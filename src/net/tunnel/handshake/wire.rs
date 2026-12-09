//! Compact binary wire codecs for `ClientHello` and `ServerHello`.
//!
//! Wire layout (strict 2-byte big-endian body length prefix):
//! - `ClientHello` (`1639` B): `len[2] | magic("NHPW")[4] | ver(1)[1] | x25519[32] | mlkem_ek[1568] | nonce[32]`
//! - `ServerHello` (`1666` B): `len[2] | x25519[32] | mlkem_ct[1568] | nonce[32] | confirm_mac[32]`

use crate::net::tunnel::TunnelError;

pub const HANDSHAKE_MAGIC: [u8; 4] = *b"NHPW";
pub const PROTOCOL_VERSION: u8 = 1;
pub const FRAME_PREFIX_LEN: usize = 2;
pub const X25519_PK_LEN: usize = 32;
pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
pub const NONCE_LEN: usize = 32;
pub const CONFIRM_MAC_LEN: usize = 32;

pub const CLIENT_HELLO_BODY_LEN: usize = 4 + 1 + X25519_PK_LEN + MLKEM1024_EK_LEN + NONCE_LEN;
pub const CLIENT_HELLO_WIRE_LEN: usize = FRAME_PREFIX_LEN + CLIENT_HELLO_BODY_LEN;

pub const SERVER_HELLO_BODY_LEN: usize =
    X25519_PK_LEN + MLKEM1024_CT_LEN + NONCE_LEN + CONFIRM_MAC_LEN;
pub const SERVER_HELLO_WIRE_LEN: usize = FRAME_PREFIX_LEN + SERVER_HELLO_BODY_LEN;

/// Length of the `ServerHello` body prefix authenticated by `confirm_mac`.
pub const SERVER_HELLO_SIGNED_LEN: usize = X25519_PK_LEN + MLKEM1024_CT_LEN + NONCE_LEN;

/// Client initiator handshake message.
#[derive(Clone)]
pub struct ClientHello {
    pub client_x25519_pk: [u8; X25519_PK_LEN],
    pub client_mlkem1024_ek: [u8; MLKEM1024_EK_LEN],
    pub client_nonce: [u8; NONCE_LEN],
}

impl ClientHello {
    /// Encodes `ClientHello` with a strict 2-byte BE length prefix.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(CLIENT_HELLO_WIRE_LEN);
        buf.extend_from_slice(&(CLIENT_HELLO_BODY_LEN as u16).to_be_bytes());
        buf.extend_from_slice(&HANDSHAKE_MAGIC);
        buf.push(PROTOCOL_VERSION);
        buf.extend_from_slice(&self.client_x25519_pk);
        buf.extend_from_slice(&self.client_mlkem1024_ek);
        buf.extend_from_slice(&self.client_nonce);
        debug_assert_eq!(buf.len(), CLIENT_HELLO_WIRE_LEN);
        buf
    }

    /// Strictly decodes and validates a length-framed `ClientHello`.
    pub fn decode(raw: &[u8]) -> Result<Self, TunnelError> {
        let body = strip_strict_prefix(raw, CLIENT_HELLO_WIRE_LEN, CLIENT_HELLO_BODY_LEN)?;
        if body[0..4] != HANDSHAKE_MAGIC {
            return Err(TunnelError::InvalidMagic);
        }
        if body[4] != PROTOCOL_VERSION {
            return Err(TunnelError::UnsupportedVersion(body[4]));
        }

        let mut client_x25519_pk = [0u8; X25519_PK_LEN];
        let mut client_mlkem1024_ek = [0u8; MLKEM1024_EK_LEN];
        let mut client_nonce = [0u8; NONCE_LEN];
        client_x25519_pk.copy_from_slice(&body[5..37]);
        client_mlkem1024_ek.copy_from_slice(&body[37..1605]);
        client_nonce.copy_from_slice(&body[1605..1637]);

        Ok(Self {
            client_x25519_pk,
            client_mlkem1024_ek,
            client_nonce,
        })
    }
}

/// Server responder handshake message with KMAC256 confirmation tag.
#[derive(Clone)]
pub struct ServerHello {
    pub server_x25519_pk: [u8; X25519_PK_LEN],
    pub mlkem1024_ct: [u8; MLKEM1024_CT_LEN],
    pub server_nonce: [u8; NONCE_LEN],
    pub confirm_mac: [u8; CONFIRM_MAC_LEN],
}

impl ServerHello {
    /// Encodes `ServerHello` with a strict 2-byte BE length prefix.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(SERVER_HELLO_WIRE_LEN);
        buf.extend_from_slice(&(SERVER_HELLO_BODY_LEN as u16).to_be_bytes());
        buf.extend_from_slice(&self.server_x25519_pk);
        buf.extend_from_slice(&self.mlkem1024_ct);
        buf.extend_from_slice(&self.server_nonce);
        buf.extend_from_slice(&self.confirm_mac);
        debug_assert_eq!(buf.len(), SERVER_HELLO_WIRE_LEN);
        buf
    }

    /// Strictly decodes and validates a length-framed `ServerHello`.
    pub fn decode(raw: &[u8]) -> Result<Self, TunnelError> {
        let body = strip_strict_prefix(raw, SERVER_HELLO_WIRE_LEN, SERVER_HELLO_BODY_LEN)?;
        let mut server_x25519_pk = [0u8; X25519_PK_LEN];
        let mut mlkem1024_ct = [0u8; MLKEM1024_CT_LEN];
        let mut server_nonce = [0u8; NONCE_LEN];
        let mut confirm_mac = [0u8; CONFIRM_MAC_LEN];
        server_x25519_pk.copy_from_slice(&body[0..32]);
        mlkem1024_ct.copy_from_slice(&body[32..1600]);
        server_nonce.copy_from_slice(&body[1600..1632]);
        confirm_mac.copy_from_slice(&body[1632..1664]);

        Ok(Self {
            server_x25519_pk,
            mlkem1024_ct,
            server_nonce,
            confirm_mac,
        })
    }
}

#[inline]
fn strip_strict_prefix(
    raw: &[u8],
    expected_wire: usize,
    expected_body: usize,
) -> Result<&[u8], TunnelError> {
    if raw.len() != expected_wire {
        return Err(TunnelError::InvalidLength {
            expected: expected_wire,
            actual: raw.len(),
        });
    }
    let body_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    if body_len != expected_body {
        return Err(TunnelError::InvalidLength {
            expected: expected_body,
            actual: body_len,
        });
    }
    Ok(&raw[FRAME_PREFIX_LEN..])
}
