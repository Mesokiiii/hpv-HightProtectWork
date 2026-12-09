//! VLESS URI parser (`vless://uuid@host:port?security=reality&sni=...#name`).

use crate::protocol::error::ProtocolError;
use crate::protocol::uri::{
    ascii_eq_ignore_case, parse_host_port, percent_decode, query_iter, split_raw_uri, ProxyKind,
    ServerProfile,
};

/// Parses a `vless://` URI into a [`ServerProfile`].
pub fn parse_vless(uri: &str) -> Result<ServerProfile, ProtocolError> {
    let parts = split_raw_uri(uri.trim_start_matches('\u{FEFF}'))?;
    let raw_uuid = parts.userinfo.ok_or(ProtocolError::MissingCredential)?;
    let uuid = percent_decode(raw_uuid);
    if uuid.is_empty() {
        return Err(ProtocolError::MissingCredential);
    }
    let (host, port) = parse_host_port(parts.host_port)?;
    let mut profile = ServerProfile::new(ProxyKind::Vless, host, port);
    profile.uuid_or_user = uuid;
    profile.network = "tcp".to_owned();
    profile.security = "none".to_owned();

    if !parts.fragment.is_empty() {
        let decoded = percent_decode(parts.fragment);
        if !decoded.is_empty() {
            profile.name = decoded;
        }
    }

    for (raw_k, raw_v) in query_iter(parts.query) {
        let val = percent_decode(raw_v);
        if ascii_eq_ignore_case(raw_k, "security") {
            if !val.is_empty() {
                profile.security = val.to_ascii_lowercase();
            }
        } else if ascii_eq_ignore_case(raw_k, "sni") {
            profile.sni = val;
        } else if ascii_eq_ignore_case(raw_k, "pbk") {
            profile.pbk = val;
        } else if ascii_eq_ignore_case(raw_k, "sid") {
            profile.sid = val;
        } else if ascii_eq_ignore_case(raw_k, "fp") {
            profile.fp = val;
        } else if ascii_eq_ignore_case(raw_k, "type") {
            if !val.is_empty() {
                profile.network = val.to_ascii_lowercase();
            }
        } else if ascii_eq_ignore_case(raw_k, "path") {
            profile.path = val;
        } else if ascii_eq_ignore_case(raw_k, "alpn") {
            profile.alpn = val;
        } else if ascii_eq_ignore_case(raw_k, "serviceName") {
            if profile.path.is_empty() && !val.is_empty() {
                profile.path = val.clone();
            }
            set_canonical_extra(&mut profile, "serviceName", val);
        } else if let Some(canon) = canonical_extra_key(raw_k) {
            set_canonical_extra(&mut profile, canon, val);
        } else {
            let decoded_k = percent_decode(raw_k);
            if let Some(canon) = canonical_extra_key(&decoded_k) {
                set_canonical_extra(&mut profile, canon, val);
            } else if !decoded_k.is_empty() {
                profile.push_extra(decoded_k, val);
            }
        }
    }

    profile.finalize_id();
    Ok(profile)
}

#[inline]
fn canonical_extra_key(k: &str) -> Option<&'static str> {
    if ascii_eq_ignore_case(k, "extra") {
        Some("extra")
    } else if ascii_eq_ignore_case(k, "host") {
        Some("host")
    } else if ascii_eq_ignore_case(k, "mode") {
        Some("mode")
    } else if ascii_eq_ignore_case(k, "pqv") || ascii_eq_ignore_case(k, "mldsa65Verify") {
        Some("pqv")
    } else if ascii_eq_ignore_case(k, "spx") {
        Some("spx")
    } else if ascii_eq_ignore_case(k, "authority") {
        Some("authority")
    } else if ascii_eq_ignore_case(k, "encryption") {
        Some("encryption")
    } else if ascii_eq_ignore_case(k, "flow") {
        Some("flow")
    } else if ascii_eq_ignore_case(k, "multiMode") {
        Some("multiMode")
    } else if ascii_eq_ignore_case(k, "headerType") {
        Some("headerType")
    } else {
        None
    }
}

fn set_canonical_extra(profile: &mut ServerProfile, key: &'static str, val: String) {
    if val.is_empty() {
        return;
    }
    if let Some(entry) = profile
        .extra_params
        .iter_mut()
        .find(|(k, _)| ascii_eq_ignore_case(k, key))
    {
        entry.0.clear();
        entry.0.push_str(key);
        entry.1 = val;
    } else {
        profile.extra_params.push((key.to_owned(), val));
    }
}
