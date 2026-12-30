//! Trojan URI parser (`trojan://password@host:port?sni=...&security=...#name`).

use crate::protocol::error::ProtocolError;
use crate::protocol::uri::{
    ascii_eq_ignore_case, parse_host_port, percent_decode_strict, query_iter, split_raw_uri,
    ProxyKind, ServerProfile,
};

/// Parses a `trojan://` URI into a [`ServerProfile`].
pub fn parse_trojan(uri: &str) -> Result<ServerProfile, ProtocolError> {
    let parts = split_raw_uri(uri)?;
    let raw_pass = parts.userinfo.ok_or(ProtocolError::MissingCredential)?;
    let password = percent_decode_strict(raw_pass)?;
    if password.is_empty() {
        return Err(ProtocolError::MissingCredential);
    }
    let (host, port) = parse_host_port(parts.host_port)?;
    let mut profile = ServerProfile::new(ProxyKind::Trojan, host, port);
    profile.secret = password;
    profile.network = "tcp".to_owned();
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
        if ascii_eq_ignore_case(&key, "sni") || ascii_eq_ignore_case(&key, "peer") {
            profile.sni = val;
        } else if ascii_eq_ignore_case(&key, "security") {
            let low = val.trim().to_ascii_lowercase();
            if matches!(low.as_str(), "none" | "plain" | "plaintext") {
                return Err(ProtocolError::InvalidField("security"));
            }
            if !low.is_empty() {
                profile.security = low;
            }
        } else if ascii_eq_ignore_case(&key, "type") {
            if !val.is_empty() {
                profile.network = val;
            }
        } else if ascii_eq_ignore_case(&key, "path") {
            profile.path = val;
        } else if ascii_eq_ignore_case(&key, "alpn") {
            profile.alpn = val;
        } else if ascii_eq_ignore_case(&key, "fp") {
            profile.fp = val;
        } else if ascii_eq_ignore_case(&key, "pbk") {
            profile.pbk = val;
        } else if ascii_eq_ignore_case(&key, "sid") {
            profile.sid = val;
        } else if ascii_eq_ignore_case(&key, "serviceName") {
            if profile.path.is_empty() {
                profile.path = val.clone();
            }
            profile.push_extra("serviceName", val);
        } else if !key.is_empty() {
            profile.push_extra(key, val);
        }
    }

    profile.finalize_id();
    Ok(profile)
}
