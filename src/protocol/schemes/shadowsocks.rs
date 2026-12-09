//! Shadowsocks URI parser: SIP002 (`ss://<b64(method:pass)>@host:port#name`),
//! plaintext (`ss://method:pass@host:port#name`), and legacy (`ss://<b64(method:pass@host:port)>#name`).

use crate::protocol::error::ProtocolError;
use crate::protocol::uri::{
    decode_base64_flexible, parse_host_port, percent_decode, query_iter, zeroize_bytes, ProxyKind,
    ServerProfile,
};

/// Parses a `ss://` or `shadowsocks://` URI into a [`ServerProfile`].
pub fn parse_shadowsocks(uri: &str) -> Result<ServerProfile, ProtocolError> {
    let sep = uri.find("://").ok_or(ProtocolError::MissingScheme)?;
    let rest = uri[sep + 3..].trim();
    if rest.is_empty() {
        return Err(ProtocolError::EmptyInput);
    }

    let (before_frag, fragment) = match rest.find('#') {
        Some(idx) => (&rest[..idx], &rest[idx + 1..]),
        None => (rest, ""),
    };
    let (body, query) = match before_frag.find('?') {
        Some(idx) => (&before_frag[..idx], &before_frag[idx + 1..]),
        None => (before_frag, ""),
    };

    let (method, password, host, port) = if let Some(at_idx) = body.rfind('@') {
        let userinfo = &body[..at_idx];
        let after_at = &body[at_idx + 1..];
        let host_port = match after_at.find('/') {
            Some(slash) => &after_at[..slash],
            None => after_at,
        };
        let (host, port) = parse_host_port(host_port)?;
        let (method, password) = decode_sip002_userinfo(userinfo)?;
        (method, password, host, port)
    } else {
        decode_legacy_body(body)?
    };

    let mut profile = ServerProfile::new(ProxyKind::Shadowsocks, host, port);
    profile.uuid_or_user = method;
    profile.secret = password;
    profile.network = "tcp".to_owned();
    profile.security = "none".to_owned();

    if !fragment.is_empty() {
        let decoded = percent_decode(fragment);
        if !decoded.is_empty() {
            profile.name = decoded;
        }
    }
    for (raw_k, raw_v) in query_iter(query) {
        profile.push_extra(percent_decode(raw_k), percent_decode(raw_v));
    }

    profile.finalize_id();
    Ok(profile)
}

fn decode_sip002_userinfo(userinfo: &str) -> Result<(String, String), ProtocolError> {
    if userinfo.is_empty() {
        return Err(ProtocolError::MissingCredential);
    }
    if let Some(colon) = userinfo.find(':') {
        let method = percent_decode(&userinfo[..colon]);
        let pass = percent_decode(&userinfo[colon + 1..]);
        if method.is_empty() || pass.is_empty() {
            return Err(ProtocolError::MissingCredential);
        }
        return Ok((method, pass));
    }
    let unescaped = percent_decode(userinfo);
    let mut raw = decode_base64_flexible(&unescaped)?;
    let res = split_method_pass(&raw);
    zeroize_bytes(&mut raw);
    res
}

fn decode_legacy_body(body: &str) -> Result<(String, String, String, u16), ProtocolError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::MissingCredential);
    }
    let mut raw = decode_base64_flexible(trimmed)
        .or_else(|_| decode_base64_flexible(trimmed.trim_end_matches('/')))?;
    let res = (|| {
        let s = core::str::from_utf8(&raw).map_err(|_| ProtocolError::InvalidUtf8)?;
        let at_idx = s.rfind('@').ok_or(ProtocolError::InvalidHostPort)?;
        let (method, pass) = split_method_pass(s[..at_idx].as_bytes())?;
        let (host, port) = parse_host_port(&s[at_idx + 1..])?;
        Ok((method, pass, host, port))
    })();
    zeroize_bytes(&mut raw);
    res
}

fn split_method_pass(raw: &[u8]) -> Result<(String, String), ProtocolError> {
    let s = core::str::from_utf8(raw).map_err(|_| ProtocolError::InvalidUtf8)?;
    let colon = s.find(':').ok_or(ProtocolError::MissingCredential)?;
    let method = s[..colon].trim();
    let pass = &s[colon + 1..];
    if method.is_empty() || pass.is_empty() {
        return Err(ProtocolError::MissingCredential);
    }
    Ok((method.to_owned(), pass.to_owned()))
}
