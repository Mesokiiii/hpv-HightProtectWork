//! VMess URI parser (`vmess://<base64-json>`).

use std::net::Ipv6Addr;

use crate::protocol::error::ProtocolError;
use crate::protocol::schemes::vmess_json::scan_json_object;
use crate::protocol::uri::split::is_valid_host_chars;
use crate::protocol::uri::{
    ascii_eq_ignore_case, decode_base64_flexible, zeroize_bytes, ProxyKind, ServerProfile,
};

/// Parses a `vmess://<base64-json>` URI into a [`ServerProfile`].
pub fn parse_vmess(uri: &str) -> Result<ServerProfile, ProtocolError> {
    let sep = uri.find("://").ok_or(ProtocolError::MissingScheme)?;
    let raw_payload = uri[sep + 3..].trim();
    let payload = match raw_payload.find('#') {
        Some(idx) => &raw_payload[..idx],
        None => raw_payload,
    };
    if payload.is_empty() {
        return Err(ProtocolError::EmptyInput);
    }

    let mut decoded = decode_base64_flexible(payload)?;
    let result = parse_vmess_json_bytes(&decoded);
    zeroize_bytes(&mut decoded);
    result
}

fn parse_vmess_json_bytes(decoded: &[u8]) -> Result<ServerProfile, ProtocolError> {
    let json_str = core::str::from_utf8(decoded).map_err(|_| ProtocolError::InvalidUtf8)?;

    let mut add = String::new();
    let mut port_str = String::new();
    let mut id = String::new();
    let mut net = String::new();
    let mut tls = String::new();
    let mut sni = String::new();
    let mut host_hdr = String::new();
    let mut path = String::new();
    let mut alpn = String::new();
    let mut fp = String::new();
    let mut ps = String::new();
    let mut extras: Vec<(String, String)> = Vec::new();

    scan_json_object(json_str, |k, v| {
        if ascii_eq_ignore_case(k, "add") {
            add = v;
        } else if ascii_eq_ignore_case(k, "port") {
            port_str = v;
        } else if ascii_eq_ignore_case(k, "id") {
            id = v;
        } else if ascii_eq_ignore_case(k, "net") {
            net = v;
        } else if ascii_eq_ignore_case(k, "tls") {
            tls = v;
        } else if ascii_eq_ignore_case(k, "sni") {
            sni = v;
        } else if ascii_eq_ignore_case(k, "host") {
            host_hdr = v;
        } else if ascii_eq_ignore_case(k, "path") {
            path = v;
        } else if ascii_eq_ignore_case(k, "alpn") {
            alpn = v;
        } else if ascii_eq_ignore_case(k, "fp") {
            fp = v;
        } else if ascii_eq_ignore_case(k, "ps") {
            ps = v;
        } else if !v.is_empty() {
            extras.push((k.to_owned(), v));
        }
    })?;

    let add_trim = add.trim();
    if add_trim.is_empty() {
        return Err(ProtocolError::MissingField("add"));
    }
    let clean_host = validate_vmess_add(add_trim)?;
    let id_trim = id.trim();
    if id_trim.is_empty() {
        return Err(ProtocolError::MissingField("id"));
    }
    if id_trim.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(ProtocolError::InvalidField("id"));
    }
    let p_trim = port_str.trim();
    if p_trim.is_empty() || !p_trim.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::InvalidField("port"));
    }
    let port: u16 = p_trim
        .parse()
        .map_err(|_| ProtocolError::InvalidField("port"))?;
    if port == 0 {
        return Err(ProtocolError::InvalidField("port"));
    }

    let mut profile = ServerProfile::new(ProxyKind::Vmess, clean_host, port);
    profile.uuid_or_user = id_trim.to_owned();
    profile.network = if net.is_empty() { "tcp".to_owned() } else { net };
    profile.security = if tls.is_empty() { "none".to_owned() } else { tls };
    profile.sni = if sni.is_empty() && ascii_eq_ignore_case(&profile.security, "tls") {
        host_hdr.clone()
    } else {
        sni
    };
    profile.path = path;
    profile.alpn = alpn;
    profile.fp = fp;
    if !ps.is_empty() {
        profile.name = ps;
    }
    if !host_hdr.is_empty() {
        profile.push_extra("host", host_hdr);
    }
    for (k, v) in extras {
        profile.push_extra(k, v);
    }

    profile.finalize_id();
    Ok(profile)
}

fn validate_vmess_add(add: &str) -> Result<String, ProtocolError> {
    if let Some(inner) = add.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.parse::<Ipv6Addr>().map_err(|_| ProtocolError::InvalidField("add"))?;
        return Ok(inner.to_owned());
    }
    if add.contains(':') {
        add.parse::<Ipv6Addr>().map_err(|_| ProtocolError::InvalidField("add"))?;
        return Ok(add.to_owned());
    }
    if !is_valid_host_chars(add) {
        return Err(ProtocolError::InvalidField("add"));
    }
    Ok(add.to_owned())
}
