//! Buffers a fragmented TLS ClientHello record up to 16 KiB before DPI splitting.

use std::io::{self, ErrorKind, Read};
use std::net::{Shutdown, TcpStream};

use crate::net::proxy::dpi::tls_hello::{
    parse_record_header, TLS_CONTENT_HANDSHAKE, TLS_HANDSHAKE_CLIENT_HELLO, TLS_RECORD_HEADER_LEN,
};

use super::relay::RELAY_BUF_SIZE;

/// Reads initial bytes for DPI processing, coalescing fragmented TLS ClientHello
/// record chunks up to `RELAY_BUF_SIZE` (16 KiB). Calls `Shutdown::Both` on error.
pub(super) fn read_initial_for_dpi(
    src: &mut TcpStream,
    dst: &TcpStream,
    buf: &mut [u8; RELAY_BUF_SIZE],
) -> io::Result<usize> {
    let mut filled = 0usize;
    loop {
        let want = if filled < TLS_RECORD_HEADER_LEN {
            if filled > 0 && buf[0] != TLS_CONTENT_HANDSHAKE {
                return Ok(filled);
            }
            if filled == 0 { RELAY_BUF_SIZE } else { TLS_RECORD_HEADER_LEN }
        } else {
            let Some(hdr) = parse_record_header(&buf[..filled]) else {
                return Ok(filled);
            };
            if hdr.content_type != TLS_CONTENT_HANDSHAKE {
                return Ok(filled);
            }
            if filled >= 6 && buf[5] != TLS_HANDSHAKE_CLIENT_HELLO {
                return Ok(filled);
            }
            let target = TLS_RECORD_HEADER_LEN
                .saturating_add(hdr.length as usize)
                .min(RELAY_BUF_SIZE);
            if filled >= target {
                return Ok(filled);
            }
            target
        };
        match src.read(&mut buf[filled..want]) {
            Ok(0) => return Ok(filled),
            Ok(n) => {
                filled += n;
                if filled > 0 && buf[0] != TLS_CONTENT_HANDSHAKE {
                    return Ok(filled);
                }
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                let _ = src.shutdown(Shutdown::Both);
                let _ = dst.shutdown(Shutdown::Both);
                return Err(e);
            }
        }
    }
}
