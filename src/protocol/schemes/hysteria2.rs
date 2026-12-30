//! Hysteria2 URI parser (`hysteria2://auth@host:port?sni=...&obfs=...#name`, `hy2://`).

use crate::protocol::error::ProtocolError;
use crate::protocol::uri::{
    ascii_eq_ignore_case, parse_host_port_opt_default, percent_decode_strict, query_iter,
    split_raw_uri, ProxyKind, ServerProfile,
};

/// Parses a `hysteria2://` or `hy2://` URI into a [`ServerProfile`].
pub fn parse_hysteria2(uri: &str) -> Result<ServerProfile, ProtocolError> {
    let parts = split_raw_uri(uri)?;
    let raw_auth = parts.userinfo.ok_or(ProtocolError::MissingCredential)?;
    let auth = percent_decode_strict(raw_auth)?;
    if auth.is_empty() {
        return Err(ProtocolError::MissingCredential);
    }
    let (host, port) = parse_host_port_opt_default(parts.host_port, Some(443))?;
    let mut profile = ServerProfile::new(ProxyKind::Hysteria2, host, port);
    profile.secret = auth;
    profile.network = "quic".to_owned();
    profile.security = "tls".to_owned();

    if !parts.fragment.is_empty() {
        let decoded = percent_decode_strict(parts.fragment)?;
        if !decoded.is_empty() {
            profile.name = decoded;
        }
    }

    for (raw_k, raw_v) in query_iter(parts.query) {
        let key = percent_decode_strict(raw_k)?;
        let val = percent_decode_strict(raw_v)?;
        if ascii_eq_ignore_case(&key, "sni") {
            profile.sni = val;
        } else if ascii_eq_ignore_case(&key, "alpn") {
            profile.alpn = val;
        } else if ascii_eq_ignore_case(&key, "fp") {
            profile.fp = val;
        } else if !key.is_empty() {
            profile.push_extra(key, val);
        }
    }

    profile.finalize_id();
    Ok(profile)
}
