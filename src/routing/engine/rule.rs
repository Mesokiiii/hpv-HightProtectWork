//! Routing decision actions, query context, and private/LAN IP classifiers.

use core::fmt;

/// Routing disposition for a packet, connection, or flow.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RouteAction {
    Proxy = 0,
    Direct = 1,
    Block = 2,
}

impl RouteAction {
    #[inline(always)]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline(always)]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Proxy),
            1 => Some(Self::Direct),
            2 => Some(Self::Block),
            _ => None,
        }
    }

    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Direct => "direct",
            Self::Block => "block",
        }
    }
}

impl From<RouteAction> for u8 {
    #[inline(always)]
    fn from(a: RouteAction) -> u8 {
        a as u8
    }
}

impl TryFrom<u8> for RouteAction {
    type Error = u8;

    #[inline(always)]
    fn try_from(v: u8) -> Result<Self, u8> {
        Self::from_u8(v).ok_or(v)
    }
}

impl fmt::Display for RouteAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Zero-copy routing metadata extracted from a packet, SOCKS/HTTP CONNECT, or flow.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct RouteContext<'a> {
    pub domain: Option<&'a str>,
    pub dst_ip_v4: Option<[u8; 4]>,
    pub dst_ip_v6: Option<[u8; 16]>,
    pub dst_port: u16,
    pub process_name: Option<&'a str>,
}

/// Returns `true` if `ip` belongs to a private/LAN, loopback, link-local,
/// CGNAT (`100.64.0.0/10`), multicast, or reserved broadcast IPv4 range.
#[inline]
pub const fn is_private_v4(ip: [u8; 4]) -> bool {
    let [a, b, _, _] = ip;
    a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (b & 0xC0) == 64)
        || (a == 169 && b == 254)
        || (a == 172 && (b & 0xF0) == 16)
        || (a == 192 && b == 168)
}

/// Returns `true` if `ip` belongs to IPv6 unspecified (`::`), loopback (`::1`),
/// ULA (`fc00::/7`), link-local (`fe80::/10`), multicast (`ff00::/8`), or
/// an IPv4-mapped private address (`::ffff:a.b.c.d`).
#[inline]
pub const fn is_private_v6(ip: [u8; 16]) -> bool {
    let v = u128::from_be_bytes(ip);
    if v == 0 || v == 1 {
        return true;
    }
    if (ip[0] & 0xFE) == 0xFC || ip[0] == 0xFF {
        return true;
    }
    if ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80 {
        return true;
    }
    let is_v4_mapped = ip[0] == 0
        && ip[1] == 0
        && ip[2] == 0
        && ip[3] == 0
        && ip[4] == 0
        && ip[5] == 0
        && ip[6] == 0
        && ip[7] == 0
        && ip[8] == 0
        && ip[9] == 0
        && ip[10] == 0xFF
        && ip[11] == 0xFF;
    if is_v4_mapped {
        return is_private_v4([ip[12], ip[13], ip[14], ip[15]]);
    }
    false
}

/// Extracts IPv4 octets from an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`).
#[inline]
pub(crate) const fn unwrap_v4_mapped(ip: [u8; 16]) -> Option<[u8; 4]> {
    if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 && ip[4] == 0 && ip[5] == 0
        && ip[6] == 0 && ip[7] == 0 && ip[8] == 0 && ip[9] == 0
        && ip[10] == 0xFF && ip[11] == 0xFF
    {
        Some([ip[12], ip[13], ip[14], ip[15]])
    } else {
        None
    }
}

/// Parses an IP target string, stripping outer `[...]` brackets and IPv6 `%zone_id`.
#[inline]
pub(crate) fn parse_ip_target(raw: &str) -> Option<std::net::IpAddr> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let bare = inner.split_once('%').map_or(inner, |(addr, _)| addr);
        return bare.parse::<std::net::Ipv6Addr>().ok().map(std::net::IpAddr::V6);
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Some(ip);
    }
    let (addr, _zone) = trimmed.split_once('%')?;
    addr.parse::<std::net::Ipv6Addr>().ok().map(std::net::IpAddr::V6)
}
