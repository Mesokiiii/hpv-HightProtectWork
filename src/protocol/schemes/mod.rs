//! Protocol-specific URI parsers and unified `parse_proxy_uri` dispatcher.

pub mod hysteria2;
pub mod pq_native;
pub mod shadowsocks;
pub mod trojan;
pub mod vless;
pub mod vmess;
pub mod vmess_json;
pub mod vmess_str;
pub mod wireguard;

use crate::protocol::error::ProtocolError;
use crate::protocol::uri::{ProxyKind, ServerProfile};

/// Parses any supported VPN/proxy URI (`vless://`, `vmess://`, `trojan://`,
/// `ss://`, `wireguard://`/`wg://`, `hysteria2://`/`hy2://`, `pqnative://`/`hpw://`).
pub fn parse_proxy_uri(uri: &str) -> Result<ServerProfile, ProtocolError> {
    let trimmed = uri.trim().trim_start_matches('\u{FEFF}').trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::EmptyInput);
    }
    let sep = trimmed.find("://").ok_or(ProtocolError::MissingScheme)?;
    let scheme = &trimmed[..sep];
    let kind = ProxyKind::from_scheme(scheme)
        .ok_or_else(|| ProtocolError::UnsupportedScheme(scheme.to_owned()))?;

    match kind {
        ProxyKind::Vless => vless::parse_vless(trimmed),
        ProxyKind::Vmess => vmess::parse_vmess(trimmed),
        ProxyKind::Trojan => trojan::parse_trojan(trimmed),
        ProxyKind::Shadowsocks => shadowsocks::parse_shadowsocks(trimmed),
        ProxyKind::WireGuard => wireguard::parse_wireguard(trimmed),
        ProxyKind::Hysteria2 => hysteria2::parse_hysteria2(trimmed),
        ProxyKind::PqNative => pq_native::parse_pq_native(trimmed),
        ProxyKind::XrayJson => Err(ProtocolError::UnsupportedScheme(scheme.to_owned())),
    }
}
