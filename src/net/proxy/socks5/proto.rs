//! Zero-alloc RFC 1928 SOCKS5 protocol parser and encoder.

pub use crate::net::proxy::socks5::consts::*;

use crate::net::proxy::addr::{validate_domain, TargetAddr};
use crate::net::proxy::error::ProxyError;

/// Parses a client RFC 1928 greeting (`[VER, NMETHODS, METHODS...]`) without allocation.
#[inline]
pub fn parse_greeting(buf: &[u8]) -> Result<&[u8], ProxyError> {
    if buf.is_empty() {
        return Err(ProxyError::UnexpectedEof);
    }
    if buf[0] != SOCKS5_VER {
        return Err(ProxyError::InvalidVersion(buf[0]));
    }
    if buf.len() < 2 {
        return Err(ProxyError::UnexpectedEof);
    }
    let nmethods = buf[1] as usize;
    if nmethods == 0 {
        return Err(ProxyError::MalformedRequest);
    }
    if buf.len() < 2 + nmethods {
        return Err(ProxyError::UnexpectedEof);
    }
    Ok(&buf[2..2 + nmethods])
}

/// Selects the negotiated authentication method from the client's offered list.
#[inline]
pub fn select_method(methods: &[u8], require_auth: bool) -> u8 {
    let wanted = if require_auth { METHOD_USER_PASS } else { METHOD_NO_AUTH };
    if methods.contains(&wanted) { wanted } else { METHOD_NO_ACCEPTABLE }
}

/// Encodes the 2-byte server method selection response.
#[inline]
pub const fn encode_method_select(method: u8) -> [u8; 2] {
    [SOCKS5_VER, method]
}

/// Parses an RFC 1928 SOCKS5 `CONNECT` request into a [`TargetAddr`].
pub fn parse_connect_request(buf: &[u8]) -> Result<TargetAddr, ProxyError> {
    if buf.len() < 4 {
        return Err(ProxyError::UnexpectedEof);
    }
    if buf[0] != SOCKS5_VER {
        return Err(ProxyError::InvalidVersion(buf[0]));
    }
    if buf[1] != CMD_CONNECT {
        return Err(ProxyError::UnsupportedCommand(buf[1]));
    }
    if buf[2] != 0x00 {
        return Err(ProxyError::MalformedRequest);
    }
    match buf[3] {
        ATYP_IPV4 => {
            if buf.len() < 10 {
                return Err(ProxyError::UnexpectedEof);
            }
            let ip = [buf[4], buf[5], buf[6], buf[7]];
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            if port == 0 { return Err(ProxyError::InvalidPort); }
            Ok(TargetAddr::Ipv4(ip, port))
        }
        ATYP_DOMAIN => {
            if buf.len() < 5 {
                return Err(ProxyError::UnexpectedEof);
            }
            let dlen = buf[4] as usize;
            if dlen == 0 {
                return Err(ProxyError::InvalidDomain);
            }
            if buf.len() < 7 + dlen {
                return Err(ProxyError::UnexpectedEof);
            }
            let host = validate_domain(&buf[5..5 + dlen])?;
            let port = u16::from_be_bytes([buf[5 + dlen], buf[6 + dlen]]);
            if port == 0 { return Err(ProxyError::InvalidPort); }
            Ok(TargetAddr::Domain(host.to_owned(), port))
        }
        ATYP_IPV6 => {
            if buf.len() < 22 {
                return Err(ProxyError::UnexpectedEof);
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&buf[4..20]);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            if port == 0 { return Err(ProxyError::InvalidPort); }
            Ok(TargetAddr::Ipv6(ip, port))
        }
        other => Err(ProxyError::UnsupportedAddrType(other)),
    }
}

/// Encodes an RFC 1928 server reply into `out`, returning total bytes written.
pub fn encode_reply(rep: u8, bind_addr: &TargetAddr, out: &mut [u8]) -> Result<usize, ProxyError> {
    match bind_addr {
        TargetAddr::Ipv4(ip, port) => {
            if out.len() < 10 {
                return Err(ProxyError::BufferTooSmall);
            }
            out[..10].copy_from_slice(&encode_ipv4_reply(rep, *ip, *port));
            Ok(10)
        }
        TargetAddr::Ipv6(ip, port) => {
            if out.len() < 22 {
                return Err(ProxyError::BufferTooSmall);
            }
            out[..4].copy_from_slice(&[SOCKS5_VER, rep, 0x00, ATYP_IPV6]);
            out[4..20].copy_from_slice(ip);
            out[20..22].copy_from_slice(&port.to_be_bytes());
            Ok(22)
        }
        TargetAddr::Domain(host, port) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(ProxyError::InvalidDomain);
            }
            let total = 7 + bytes.len();
            if out.len() < total {
                return Err(ProxyError::BufferTooSmall);
            }
            out[..5].copy_from_slice(&[SOCKS5_VER, rep, 0x00, ATYP_DOMAIN, bytes.len() as u8]);
            out[5..5 + bytes.len()].copy_from_slice(bytes);
            out[5 + bytes.len()..total].copy_from_slice(&port.to_be_bytes());
            Ok(total)
        }
    }
}

/// Fast zero-alloc stack encoder for IPv4 SOCKS5 replies.
#[inline]
pub const fn encode_ipv4_reply(rep: u8, ip: [u8; 4], port: u16) -> [u8; 10] {
    let p = port.to_be_bytes();
    [SOCKS5_VER, rep, 0x00, ATYP_IPV4, ip[0], ip[1], ip[2], ip[3], p[0], p[1]]
}
