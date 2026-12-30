//! Stream I/O helpers for length-framed handshake messages.

use std::io::{Read, Write};

use super::wire::{CLIENT_HELLO_WIRE_LEN, FRAME_PREFIX_LEN, SERVER_HELLO_WIRE_LEN};
use crate::net::tunnel::TunnelError;

/// Writes a length-framed handshake message completely and flushes `writer`.
pub fn write_handshake_frame<W: Write>(writer: &mut W, frame: &[u8]) -> Result<(), TunnelError> {
    writer.write_all(frame)?;
    writer.flush()?;
    Ok(())
}

/// Reads an exact length-prefixed handshake frame matching `expected_wire_len`.
pub fn read_handshake_frame<R: Read>(
    reader: &mut R,
    expected_wire_len: usize,
) -> Result<Vec<u8>, TunnelError> {
    let max_wire = FRAME_PREFIX_LEN + (u16::MAX as usize);
    if expected_wire_len < FRAME_PREFIX_LEN || expected_wire_len > max_wire {
        return Err(TunnelError::InvalidLength {
            expected: max_wire,
            actual: expected_wire_len,
        });
    }
    let mut prefix = [0u8; FRAME_PREFIX_LEN];
    reader.read_exact(&mut prefix)?;
    let body_len = u16::from_be_bytes(prefix) as usize;
    let expected_body = expected_wire_len - FRAME_PREFIX_LEN;
    if body_len != expected_body {
        return Err(TunnelError::InvalidLength {
            expected: expected_body,
            actual: body_len,
        });
    }
    let mut buf = vec![0u8; expected_wire_len];
    buf[0..FRAME_PREFIX_LEN].copy_from_slice(&prefix);
    reader.read_exact(&mut buf[FRAME_PREFIX_LEN..])?;
    Ok(buf)
}

/// Reads a strictly length-framed `ClientHello` from `reader`.
#[inline]
pub fn read_client_hello<R: Read>(reader: &mut R) -> Result<Vec<u8>, TunnelError> {
    read_handshake_frame(reader, CLIENT_HELLO_WIRE_LEN)
}

/// Reads a strictly length-framed `ServerHello` from `reader`.
#[inline]
pub fn read_server_hello<R: Read>(reader: &mut R) -> Result<Vec<u8>, TunnelError> {
    read_handshake_frame(reader, SERVER_HELLO_WIRE_LEN)
}
