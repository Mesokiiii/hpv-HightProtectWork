//! Shadowsocks URI parser: SIP002 (`ss://<b64(method:pass)>@host:port#name`),
//! plaintext (`ss://method:pass@host:port#name`), and legacy (`ss://<b64(method:pass@host:port)>#name`).

use crate::protocol::error::ProtocolError;
use crate::protocol::uri::{
    ascii_eq_ignore_case, decode_base64_flexible, parse_host_port, percent_decode_strict,
    query_iter, zeroize_bytes, zeroize_string, ProxyKind, ServerProfile,
};

const ALLOWED_METHODS: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// Parses a `ss://` or `shadowsocks://` URI into a [`ServerProfile`].
pub fn parse_shadowsocks(uri: &str) -> Result<ServerProfile, ProtocolError> {
    let clean_uri = uri.trim().trim_start_matches('\u{FEFF}').trim();
    let sep = clean_uri.find("://").ok_or(ProtocolError::MissingScheme)?;
    let rest = clean_uri[sep + 3..].trim();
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
        let host_port = after_at.find('/').map_or(after_at, |s| &after_at[..s]);
        let (host, port) = parse_host_port(host_port)?;
        let (method, password) = decode_sip002_userinfo(userinfo)?;
        (method, password, host, port)
    } else {
        decode_legacy_body(body)?
    };
    let method_low = validate_method(&method)?;

    let mut profile = ServerProfile::new(ProxyKind::Shadowsocks, host, port);
    profile.uuid_or_user = method_low;
    profile.secret = password;
    profile.network = "tcp".to_owned();
    profile.security = "none".to_owned();

    if !fragment.is_empty() {
        let decoded = percent_decode_strict(fragment)?;
        if !decoded.is_empty() {
            profile.name = decoded;
        }
    }
    for (raw_k, raw_v) in query_iter(query) {
        let key = percent_decode_strict(raw_k)?;
        let val = percent_decode_strict(raw_v)?;
        if ascii_eq_ignore_case(&key, "plugin") {
            if !val.is_empty() {
                profile.push_extra("plugin", sanitize_plugin(&val)?);
            }
        } else if !key.is_empty() {
            profile.push_extra(key, val);
        }
    }

    profile.finalize_id();
    Ok(profile)
}

fn decode_sip002_userinfo(userinfo: &str) -> Result<(String, String), ProtocolError> {
    if userinfo.is_empty() {
        return Err(ProtocolError::MissingCredential);
    }
    let mut unescaped = percent_decode_strict(userinfo)?;
    if unescaped.contains(':') {
        let res = split_method_pass(unescaped.as_bytes());
        zeroize_string(&mut unescaped);
        return res;
    }
    let mut raw = decode_base64_flexible(&unescaped)?;
    zeroize_string(&mut unescaped);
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

fn validate_method(method: &str) -> Result<String, ProtocolError> {
    let low = method.trim().to_ascii_lowercase();
    if ALLOWED_METHODS.contains(&low.as_str()) {
        Ok(low)
    } else {
        Err(ProtocolError::InvalidField("method"))
    }
}

fn sanitize_plugin(raw: &str) -> Result<String, ProtocolError> {
    if raw.bytes().any(|b| {
        b < 0x20 || b == 0x7F || matches!(b, b'|' | b'&' | b'`' | b'$' | b'<' | b'>' | b'\\' | b'"' | b'\'')
    }) {
        return Err(ProtocolError::InvalidField("plugin"));
    }
    let bin = raw.split(';').next().unwrap_or("").trim();
    let ok = !bin.is_empty()
        && bin != "."
        && !bin.contains("..")
        && bin.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok { Ok(raw.to_owned()) } else { Err(ProtocolError::InvalidField("plugin")) }
}
