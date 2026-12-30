//! Server-side HTTP `CONNECT` proxy tunnel handshake with exact-byte framing.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::net::proxy::addr::TargetAddr;
use crate::net::proxy::error::ProxyError;
use crate::net::proxy::http::parser::{find_header_end, parse_http_request, HttpMethod};

/// Maximum accepted HTTP request head size (8 KiB, stack-allocated).
pub const MAX_HTTP_HEADER_BYTES: usize = 8192;
const HTTP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

struct SavedTimeouts {
    prev_read: Option<Duration>,
    prev_write: Option<Duration>,
}

impl SavedTimeouts {
    fn apply(stream: &TcpStream, timeout: Duration) -> Self {
        let prev_read = stream.read_timeout().ok().flatten();
        let prev_write = stream.write_timeout().ok().flatten();
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        Self { prev_read, prev_write }
    }

    fn restore(self, stream: &TcpStream) {
        let _ = stream.set_read_timeout(self.prev_read);
        let _ = stream.set_write_timeout(self.prev_write);
    }
}

/// Wire response sent to acknowledge an established HTTP `CONNECT` tunnel.
pub const HTTP_200_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// Reads an HTTP `CONNECT` request from `stream`, sends `200 Connection Established`,
/// and returns the requested [`TargetAddr`].
///
/// Uses `peek` + exact consumption so any pipelined bytes immediately following
/// `\r\n\r\n` remain untouched in the kernel socket receive buffer.
pub fn handle_http_connect(stream: &mut TcpStream) -> Result<TargetAddr, ProxyError> {
    let saved = SavedTimeouts::apply(stream, HTTP_HANDSHAKE_TIMEOUT);
    let res = match read_http_connect_inner(stream) {
        Ok(target) => {
            send_http_established(stream)?;
            Ok(target)
        }
        Err(ProxyError::UnsupportedHttpMethod) => {
            let _ = send_http_error(stream, 405, "Method Not Allowed");
            Err(ProxyError::UnsupportedHttpMethod)
        }
        Err(ProxyError::HeaderTooLarge) => {
            let _ = send_http_error(stream, 431, "Request Header Fields Too Large");
            Err(ProxyError::HeaderTooLarge)
        }
        Err(e) => Err(e),
    };
    saved.restore(stream);
    res
}

/// Reads and validates an HTTP `CONNECT` request head WITHOUT sending the `200`
/// response yet (for callers that dial upstream before replying).
pub fn read_http_connect(stream: &mut TcpStream) -> Result<TargetAddr, ProxyError> {
    let saved = SavedTimeouts::apply(stream, HTTP_HANDSHAKE_TIMEOUT);
    let res = read_http_connect_inner(stream);
    saved.restore(stream);
    res
}

fn read_http_connect_inner(stream: &mut TcpStream) -> Result<TargetAddr, ProxyError> {
    let mut buf = [0u8; MAX_HTTP_HEADER_BYTES];
    let head_len = read_http_head_exact(stream, &mut buf)?;
    let req = parse_http_request(&buf[..head_len])?;
    if req.method != HttpMethod::Connect {
        return Err(ProxyError::UnsupportedHttpMethod);
    }
    Ok(req.target)
}

/// Writes `HTTP/1.1 200 Connection Established\r\n\r\n` and flushes `stream`.
#[inline]
pub fn send_http_established(stream: &mut TcpStream) -> Result<(), ProxyError> {
    stream.write_all(HTTP_200_ESTABLISHED)?;
    stream.flush()?;
    Ok(())
}

/// Writes a minimal HTTP/1.1 error response using a stack buffer (zero alloc).
pub fn send_http_error(stream: &mut TcpStream, status: u16, reason: &str) -> Result<(), ProxyError> {
    let mut out = [0u8; 256];
    let cap = out.len();
    let mut cursor: &mut [u8] = &mut out;
    let res = write!(
        cursor,
        "HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    if res.is_err() {
        return Err(ProxyError::BufferTooSmall);
    }
    let rem = cursor.len();
    let written = cap - rem;
    stream.write_all(&out[..written])?;
    stream.flush()?;
    Ok(())
}

/// Consumes up to and including `\r\n\r\n` from `stream` without over-reading
/// subsequent tunnel bytes (e.g. pipelined TLS ClientHello).
fn read_http_head_exact(
    stream: &mut TcpStream,
    buf: &mut [u8; MAX_HTTP_HEADER_BYTES],
) -> Result<usize, ProxyError> {
    let mut len = 0usize;
    loop {
        if len >= MAX_HTTP_HEADER_BYTES {
            return Err(ProxyError::HeaderTooLarge);
        }
        let n = match stream.peek(&mut buf[len..]) {
            Ok(0) => return Err(ProxyError::UnexpectedEof),
            Ok(n) => n,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProxyError::Io(e)),
        };

        if let Some(end) = find_header_end(&buf[..len + n]) {
            let consume = end - len;
            stream.read_exact(&mut buf[len..len + consume])?;
            return Ok(end);
        }

        if len + n >= MAX_HTTP_HEADER_BYTES {
            return Err(ProxyError::HeaderTooLarge);
        }
        stream.read_exact(&mut buf[len..len + n])?;
        len += n;
    }
}
