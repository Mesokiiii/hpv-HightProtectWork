//! Post-Quantum native tunnel URI parser (`pqnative://`, `hpw://`, `pq://`).

use crate::protocol::error::ProtocolError;
use crate::protocol::uri::{
    ascii_eq_ignore_case, parse_host_port, percent_decode, query_iter, split_raw_uri, ProxyKind,
    ServerProfile,
};

/// Parses a `pqnative://` / `hpw://` / `pq://` URI into a [`ServerProfile`].
pub fn parse_pq_native(uri: &str) -> Result<ServerProfile, ProtocolError> {
    let parts = split_raw_uri(uri)?;
    let raw_id = parts.userinfo.ok_or(ProtocolError::MissingCredential)?;
    let user = percent_decode(raw_id);
    if user.is_empty() {
        return Err(ProtocolError::MissingCredential);
    }
    let (host, port) = parse_host_port(parts.host_port)?;
    let mut profile = ServerProfile::new(ProxyKind::PqNative, host, port);
    profile.uuid_or_user = user;
    profile.network = "udp".to_owned();
    profile.security = "pq-hybrid".to_owned();

    if !parts.fragment.is_empty() {
        let decoded = percent_decode(parts.fragment);
        if !decoded.is_empty() {
            profile.name = decoded;
        }
    }

    for (raw_k, raw_v) in query_iter(parts.query) {
        let val = percent_decode(raw_v);
        if ascii_eq_ignore_case(raw_k, "pbk") {
            profile.pbk = val;
        } else if ascii_eq_ignore_case(raw_k, "sid") {
            profile.sid = val;
        } else if ascii_eq_ignore_case(raw_k, "sni") {
            profile.sni = val;
        } else if ascii_eq_ignore_case(raw_k, "fp") {
            profile.fp = val;
        } else if ascii_eq_ignore_case(raw_k, "alpn") {
            profile.alpn = val;
        } else if ascii_eq_ignore_case(raw_k, "security") && !val.is_empty() {
            profile.security = val;
        } else if (ascii_eq_ignore_case(raw_k, "network") || ascii_eq_ignore_case(raw_k, "type"))
            && !val.is_empty()
        {
            profile.network = val;
        } else if ascii_eq_ignore_case(raw_k, "secret") {
            profile.secret = val;
        } else if ascii_eq_ignore_case(raw_k, "path") {
            profile.path = val;
        } else {
            profile.push_extra(percent_decode(raw_k), val);
        }
    }

    profile.finalize_id();
    Ok(profile)
}
