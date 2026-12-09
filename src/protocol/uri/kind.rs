//! Supported VPN/proxy transport protocol enum (`ProxyKind`).

use core::fmt;

use crate::protocol::uri::util::ascii_eq_ignore_case;

/// Supported VPN/proxy transport protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyKind {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    WireGuard,
    Hysteria2,
    PqNative,
    XrayJson,
}

impl ProxyKind {
    /// Canonical lowercase protocol identifier.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::WireGuard => "wireguard",
            Self::Hysteria2 => "hysteria2",
            Self::PqNative => "pqnative",
            Self::XrayJson => "xray-json",
        }
    }

    /// Maps a URI scheme (case-insensitive) to a [`ProxyKind`].
    pub fn from_scheme(scheme: &str) -> Option<Self> {
        if ascii_eq_ignore_case(scheme, "vless") {
            Some(Self::Vless)
        } else if ascii_eq_ignore_case(scheme, "vmess") {
            Some(Self::Vmess)
        } else if ascii_eq_ignore_case(scheme, "trojan") {
            Some(Self::Trojan)
        } else if ascii_eq_ignore_case(scheme, "ss") || ascii_eq_ignore_case(scheme, "shadowsocks")
        {
            Some(Self::Shadowsocks)
        } else if ascii_eq_ignore_case(scheme, "wireguard") || ascii_eq_ignore_case(scheme, "wg") {
            Some(Self::WireGuard)
        } else if ascii_eq_ignore_case(scheme, "hysteria2") || ascii_eq_ignore_case(scheme, "hy2") {
            Some(Self::Hysteria2)
        } else if ascii_eq_ignore_case(scheme, "pqnative")
            || ascii_eq_ignore_case(scheme, "hpw")
            || ascii_eq_ignore_case(scheme, "pq")
        {
            Some(Self::PqNative)
        } else if ascii_eq_ignore_case(scheme, "xray-json")
            || ascii_eq_ignore_case(scheme, "xrayjson")
        {
            Some(Self::XrayJson)
        } else {
            None
        }
    }
}

impl fmt::Display for ProxyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
