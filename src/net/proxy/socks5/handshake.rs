//! Server-side SOCKS5 handshake (RFC 1928 + optional RFC 1929 authentication).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::net::proxy::addr::TargetAddr;
use crate::net::proxy::error::ProxyError;
use crate::net::proxy::socks5::auth::{negotiate_user_pass, Socks5Credentials};
use crate::net::proxy::socks5::proto::{
    encode_ipv4_reply, encode_method_select, encode_reply, parse_connect_request, parse_greeting,
    select_method, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, CMD_CONNECT, MAX_SOCKS5_FRAME,
    METHOD_NO_ACCEPTABLE, METHOD_USER_PASS, REP_ATYP_NOT_SUPPORTED, REP_CMD_NOT_SUPPORTED,
    REP_SUCCEEDED, SOCKS5_VER,
};

const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

struct SavedTimeouts { prev_read: Option<Duration>, prev_write: Option<Duration> }
impl SavedTimeouts {
    fn apply(stream: &TcpStream, timeout: Duration) -> Self {
        let (prev_read, prev_write) = (stream.read_timeout().ok().flatten(), stream.write_timeout().ok().flatten());
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        Self { prev_read, prev_write }
    }
    fn restore(self, stream: &TcpStream) {
        let _ = stream.set_read_timeout(self.prev_read);
        let _ = stream.set_write_timeout(self.prev_write);
    }
}

/// Completes a server-side SOCKS5 handshake (no auth) and replies `REP_SUCCEEDED`.
#[inline]
pub fn accept_socks5(stream: &mut TcpStream) -> Result<TargetAddr, ProxyError> {
    accept_socks5_with_auth(stream, None)
}

/// Completes a server-side SOCKS5 handshake with optional RFC 1929 credentials,
/// replying `REP_SUCCEEDED` (`0.0.0.0:0`) so the client can begin streaming data.
pub fn accept_socks5_with_auth(
    stream: &mut TcpStream,
    auth: Option<&Socks5Credentials>,
) -> Result<TargetAddr, ProxyError> {
    let saved = SavedTimeouts::apply(stream, SOCKS5_HANDSHAKE_TIMEOUT);
    let res = read_socks5_request_inner(stream, auth).and_then(|target| {
        send_socks5_reply(stream, REP_SUCCEEDED, &TargetAddr::Ipv4([0, 0, 0, 0], 0))?;
        Ok(target)
    });
    saved.restore(stream);
    res
}

/// Runs greeting, optional RFC 1929 auth, and parses the `CONNECT` request
/// WITHOUT sending the final `REP_SUCCEEDED` reply (for dial-before-reply flows).
pub fn read_socks5_request(
    stream: &mut TcpStream,
    auth: Option<&Socks5Credentials>,
) -> Result<TargetAddr, ProxyError> {
    let saved = SavedTimeouts::apply(stream, SOCKS5_HANDSHAKE_TIMEOUT);
    let res = read_socks5_request_inner(stream, auth);
    saved.restore(stream);
    res
}

fn read_socks5_request_inner(
    stream: &mut TcpStream,
    auth: Option<&Socks5Credentials>,
) -> Result<TargetAddr, ProxyError> {
    // 1. Greeting: [VER, NMETHODS, METHODS...]
    let mut greet = [0u8; 257];
    stream.read_exact(&mut greet[..2])?;
    if greet[0] != SOCKS5_VER {
        return Err(ProxyError::InvalidVersion(greet[0]));
    }
    let nmethods = greet[1] as usize;
    if nmethods == 0 {
        return Err(ProxyError::MalformedRequest);
    }
    stream.read_exact(&mut greet[2..2 + nmethods])?;
    let methods = parse_greeting(&greet[..2 + nmethods])?;

    // 2. Method negotiation
    let chosen = select_method(methods, auth.is_some());
    stream.write_all(&encode_method_select(chosen))?;
    stream.flush()?;
    if chosen == METHOD_NO_ACCEPTABLE {
        return Err(ProxyError::UnsupportedMethod);
    }
    if chosen == METHOD_USER_PASS {
        let creds = auth.ok_or(ProxyError::UnsupportedMethod)?;
        negotiate_user_pass(stream, creds)?;
    }

    // 3. Request: [VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT]
    let mut req = [0u8; MAX_SOCKS5_FRAME];
    stream.read_exact(&mut req[..4])?;
    if req[0] != SOCKS5_VER {
        return Err(ProxyError::InvalidVersion(req[0]));
    }
    if req[1] != CMD_CONNECT {
        let _ = stream.write_all(&encode_ipv4_reply(REP_CMD_NOT_SUPPORTED, [0; 4], 0));
        return Err(ProxyError::UnsupportedCommand(req[1]));
    }
    if req[2] != 0x00 {
        return Err(ProxyError::MalformedRequest);
    }

    let total = match req[3] {
        ATYP_IPV4 => {
            stream.read_exact(&mut req[4..10])?;
            10
        }
        ATYP_IPV6 => {
            stream.read_exact(&mut req[4..22])?;
            22
        }
        ATYP_DOMAIN => {
            stream.read_exact(&mut req[4..5])?;
            let dlen = req[4] as usize;
            if dlen == 0 {
                return Err(ProxyError::InvalidDomain);
            }
            let end = 5 + dlen + 2;
            stream.read_exact(&mut req[5..end])?;
            end
        }
        other => {
            let _ = stream.write_all(&encode_ipv4_reply(REP_ATYP_NOT_SUPPORTED, [0; 4], 0));
            return Err(ProxyError::UnsupportedAddrType(other));
        }
    };

    parse_connect_request(&req[..total])
}

/// Encodes and writes an RFC 1928 reply onto `stream`.
pub fn send_socks5_reply(
    stream: &mut TcpStream,
    rep: u8,
    bind_addr: &TargetAddr,
) -> Result<(), ProxyError> {
    let mut buf = [0u8; MAX_SOCKS5_FRAME];
    let n = encode_reply(rep, bind_addr, &mut buf)?;
    stream.write_all(&buf[..n])?;
    stream.flush()?;
    Ok(())
}
