//! WireGuard URI parser (`wireguard://privkey@host:port?publickey=...&address=...&mtu=...#name`).

use crate::protocol::error::ProtocolError;
use crate::protocol::uri::{
    ascii_eq_ignore_case, parse_host_port, percent_decode_strict, query_iter, split_raw_uri,
    ProxyKind, ServerProfile,
};

/// Parses a `wireguard://` or `wg://` URI into a [`ServerProfile`].
pub fn parse_wireguard(uri: &str) -> Result<ServerProfile, ProtocolError> {
    let parts = split_raw_uri(uri)?;
    let raw_key = parts.userinfo.ok_or(ProtocolError::MissingCredential)?;
    let privkey = percent_decode_strict(raw_key)?;
    if privkey.is_empty() {
        return Err(ProtocolError::MissingCredential);
    }
    let (host, port) = parse_host_port(parts.host_port)?;
    let mut profile = ServerProfile::new(ProxyKind::WireGuard, host, port);
    profile.secret = privkey;
    profile.network = "udp".to_owned();
    profile.security = "wireguard".to_owned();

    if !parts.fragment.is_empty() {
        let decoded = percent_decode_strict(parts.fragment)?;
        if !decoded.is_empty() {
            profile.name = decoded;
        }
    }

    for (raw_k, raw_v) in query_iter(parts.query) {
        let key = percent_decode_strict(raw_k)?;
        let val = percent_decode_strict(raw_v)?;
        if ascii_eq_ignore_case(&key, "publickey")
            || ascii_eq_ignore_case(&key, "pubkey")
            || ascii_eq_ignore_case(&key, "pbk")
        {
            profile.pbk = val;
        } else if ascii_eq_ignore_case(&key, "mtu") {
            if !val.is_empty() {
                if !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ProtocolError::InvalidField("mtu"));
                }
                let mtu: u16 = val.parse().map_err(|_| ProtocolError::InvalidField("mtu"))?;
                if !(576..=9000).contains(&mtu) {
                    return Err(ProtocolError::InvalidField("mtu"));
                }
                profile.push_extra("mtu", val);
            }
        } else if !key.is_empty() {
            profile.push_extra(key, val);
        }
    }

    if profile.pbk.is_empty() {
        return Err(ProtocolError::MissingField("publickey"));
    }

    profile.finalize_id();
    Ok(profile)
}
