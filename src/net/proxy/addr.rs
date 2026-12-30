//! Target destination address types and zero-alloc host/authority validation.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs};

use crate::net::proxy::error::ProxyError;

/// Maximum length of a SOCKS5/DNS domain name in bytes (RFC 1928 single-byte len).
pub const MAX_DOMAIN_LEN: usize = 255;

/// Proxy destination address resolved from SOCKS5 or HTTP requests.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ipv4([u8; 4], u16),
    Ipv6([u8; 16], u16),
    Domain(String, u16),
}

impl TargetAddr {
    /// Returns the destination TCP/UDP port.
    #[inline]
    pub const fn port(&self) -> u16 {
        match self {
            Self::Ipv4(_, p) | Self::Ipv6(_, p) | Self::Domain(_, p) => *p,
        }
    }

    /// Converts numeric IP targets directly to a `SocketAddr` without DNS lookup.
    #[inline]
    pub fn to_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Ipv4(ip, p) => Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(*ip), *p))),
            Self::Ipv6(ip, p) => {
                Some(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(*ip), *p, 0, 0)))
            }
            Self::Domain(_, _) => None,
        }
    }

    /// Constructs a `TargetAddr` from a concrete `SocketAddr`.
    #[inline]
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Self::Ipv4(v4.ip().octets(), v4.port()),
            SocketAddr::V6(v6) => Self::Ipv6(v6.ip().octets(), v6.port()),
        }
    }

    /// Resolves this target to concrete `SocketAddr`s (using OS DNS only for `Domain`).
    pub fn resolve(&self) -> io::Result<Vec<SocketAddr>> {
        if let Some(sa) = self.to_socket_addr() {
            return Ok(vec![sa]);
        }
        match self {
            Self::Domain(host, port) => Ok((host.as_str(), *port).to_socket_addrs()?.collect()),
            _ => unreachable!(),
        }
    }

    /// Parses an HTTP `host[:port]` or `[ipv6][:port]` authority string.
    /// When `default_port` is `None`, an explicit non-zero port is required.
    pub fn parse_authority(authority: &str, default_port: Option<u16>) -> Result<Self, ProxyError> {
        if authority.is_empty() {
            return Err(ProxyError::MalformedRequest);
        }
        if let Some(rest) = authority.strip_prefix('[') {
            let close = rest.find(']').ok_or(ProxyError::MalformedRequest)?;
            let ip: Ipv6Addr = rest[..close].parse().map_err(|_| ProxyError::MalformedRequest)?;
            let port = parse_optional_port(&rest[close + 1..], default_port)?;
            return Ok(Self::Ipv6(ip.octets(), port));
        }

        let (host, port) = match authority.rfind(':') {
            Some(colon) => {
                let h = &authority[..colon];
                if h.contains(':') {
                    return Err(ProxyError::MalformedRequest);
                }
                (h, parse_port_str(&authority[colon + 1..])?)
            }
            None => (authority, default_port.ok_or(ProxyError::InvalidPort)?),
        };

        if let Ok(ip4) = host.parse::<Ipv4Addr>() {
            return Ok(Self::Ipv4(ip4.octets(), port));
        }
        let valid = validate_domain(host.as_bytes())?;
        Ok(Self::Domain(valid.to_owned(), port))
    }
}

/// Validates a domain byte slice without heap allocation.
#[inline]
pub fn validate_domain(bytes: &[u8]) -> Result<&str, ProxyError> {
    if bytes.is_empty()
        || bytes.len() > MAX_DOMAIN_LEN
        || bytes[0] == b'.'
        || bytes[0] == b'-'
        || bytes[bytes.len() - 1] == b'-'
        || bytes.windows(2).any(|w| w == b"..")
    {
        return Err(ProxyError::InvalidDomain);
    }
    let trimmed = bytes.strip_suffix(b".").unwrap_or(bytes);
    if trimmed.is_empty()
        || trimmed.split(|&b| b == b'.').any(|lbl| {
            lbl.is_empty()
                || lbl.len() > 63
                || lbl[0] == b'-'
                || lbl[lbl.len() - 1] == b'-'
                || !lbl.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(ProxyError::InvalidDomain);
    }
    core::str::from_utf8(bytes).map_err(|_| ProxyError::InvalidDomain)
}

#[inline]
fn parse_optional_port(tail: &str, default_port: Option<u16>) -> Result<u16, ProxyError> {
    if tail.is_empty() {
        return default_port.ok_or(ProxyError::InvalidPort);
    }
    parse_port_str(tail.strip_prefix(':').ok_or(ProxyError::MalformedRequest)?)
}

#[inline]
fn parse_port_str(s: &str) -> Result<u16, ProxyError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyError::InvalidPort);
    }
    let port: u16 = s.parse().map_err(|_| ProxyError::InvalidPort)?;
    if port == 0 { Err(ProxyError::InvalidPort) } else { Ok(port) }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip, port) => write!(f, "{}:{port}", Ipv4Addr::from(*ip)),
            Self::Ipv6(ip, port) => write!(f, "[{}]:{port}", Ipv6Addr::from(*ip)),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}
