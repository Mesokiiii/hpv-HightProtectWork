//! VMess URI parser (`vmess://<base64-json>`).

use crate::protocol::error::ProtocolError;
use crate::protocol::schemes::vmess_json::scan_json_object;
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

    if add.trim().is_empty() {
        return Err(ProtocolError::MissingField("add"));
    }
    if id.trim().is_empty() {
        return Err(ProtocolError::MissingField("id"));
    }
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| ProtocolError::InvalidField("port"))?;
    if port == 0 {
        return Err(ProtocolError::InvalidField("port"));
    }

    let mut profile = ServerProfile::new(ProxyKind::Vmess, add.trim().to_owned(), port);
    profile.uuid_or_user = id.trim().to_owned();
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
