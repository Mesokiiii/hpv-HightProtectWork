//! WireGuard URI parser (`wireguard://privkey@host:port?publickey=...&address=...&mtu=...#name`).

use crate::protocol::error::ProtocolError;
use crate::protocol::uri::{
    ascii_eq_ignore_case, parse_host_port, percent_decode, query_iter, split_raw_uri, ProxyKind,
    ServerProfile,
};

/// Parses a `wireguard://` or `wg://` URI into a [`ServerProfile`].
pub fn parse_wireguard(uri: &str) -> Result<ServerProfile, ProtocolError> {
    let parts = split_raw_uri(uri)?;
    let raw_key = parts.userinfo.ok_or(ProtocolError::MissingCredential)?;
    let privkey = percent_decode(raw_key);
    if privkey.is_empty() {
        return Err(ProtocolError::MissingCredential);
    }
    let (host, port) = parse_host_port(parts.host_port)?;
    let mut profile = ServerProfile::new(ProxyKind::WireGuard, host, port);
    profile.secret = privkey;
    profile.network = "udp".to_owned();
    profile.security = "wireguard".to_owned();

    if !parts.fragment.is_empty() {
        let decoded = percent_decode(parts.fragment);
        if !decoded.is_empty() {
            profile.name = decoded;
        }
    }

    for (raw_k, raw_v) in query_iter(parts.query) {
        let val = percent_decode(raw_v);
        if ascii_eq_ignore_case(raw_k, "publickey")
            || ascii_eq_ignore_case(raw_k, "pubkey")
            || ascii_eq_ignore_case(raw_k, "pbk")
        {
            profile.pbk = val;
        } else if ascii_eq_ignore_case(raw_k, "mtu") {
            if !val.is_empty() {
                let _: u16 = val.parse().map_err(|_| ProtocolError::InvalidField("mtu"))?;
                profile.push_extra("mtu", val);
            }
        } else {
            profile.push_extra(percent_decode(raw_k), val);
        }
    }

    if profile.pbk.is_empty() {
        return Err(ProtocolError::MissingField("publickey"));
    }

    profile.finalize_id();
    Ok(profile)
}
