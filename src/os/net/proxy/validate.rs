//! Strict WinINet proxy endpoint and control-character validators.

use std::net::Ipv6Addr;

use crate::os::net::{OsNetError, OsNetResult};

pub(super) fn validate_no_ctrl_or_nul(s: &str, err: &'static str) -> OsNetResult<()> {
    if s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(OsNetError::InvalidInput(err));
    }
    Ok(())
}

/// Validates strict `"host:port"` (including `[::1]:port` and optional single `http=`/`https=` prefix).
pub fn validate_proxy_host_port(host_port: &str) -> OsNetResult<()> {
    validate_no_ctrl_or_nul(host_port, "proxy host:port contains invalid control or NUL byte")?;
    let trimmed = host_port.trim();
    let bad_byte = |b: u8| {
        b <= 0x20 || matches!(b, b';' | b'"' | b'<' | b'>' | b'\\' | b'?' | b'#' | b',')
    };
    if trimmed.is_empty() || trimmed.bytes().any(bad_byte) {
        return Err(OsNetError::InvalidInput("proxy host:port contains forbidden delimiter or whitespace"));
    }
    let endpoint = match trimmed.split_once('=') {
        Some((s, rest)) if (s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https")) && !rest.contains('=') => rest,
        Some(_) => return Err(OsNetError::InvalidInput("unsupported or malformed proxy scheme prefix")),
        None => trimmed,
    };
    let (host, port_str) = if let Some(v6) = endpoint.strip_prefix('[') {
        let (h, p) = v6.split_once("]:").ok_or(OsNetError::InvalidInput("malformed IPv6 bracketed proxy endpoint"))?;
        if h.contains('[') || h.contains(']') || h.parse::<Ipv6Addr>().is_err() {
            return Err(OsNetError::InvalidInput("invalid bracketed IPv6 proxy host"));
        }
        (h, p)
    } else {
        let (h, p) = endpoint.rsplit_once(':').ok_or(OsNetError::InvalidInput("proxy endpoint must contain ':port'"))?;
        if h.contains(':') || h.contains('[') || h.contains(']') {
            return Err(OsNetError::InvalidInput("unbracketed IPv6 or unbalanced brackets in proxy host"));
        }
        (h, p)
    };
    if host.is_empty() || host.contains('/') || host.contains('@') {
        return Err(OsNetError::InvalidInput("proxy host is empty or invalid"));
    }
    let port: u16 = port_str.parse().map_err(|_| OsNetError::InvalidInput("invalid proxy port"))?;
    if port == 0 {
        return Err(OsNetError::InvalidInput("proxy port must be in 1..=65535"));
    }
    Ok(())
}
