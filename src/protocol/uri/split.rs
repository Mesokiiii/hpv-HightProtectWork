//! Zero-allocation structural URI splitter and `host:port` parser (IPv4/IPv6/domain).

use std::net::Ipv6Addr;

use crate::protocol::error::ProtocolError;

/// Zero-copy structural view of `scheme://[userinfo@]host:port[/path][?query][#fragment]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawUriParts<'a> {
    pub scheme: &'a str,
    pub authority: &'a str,
    pub userinfo: Option<&'a str>,
    pub host_port: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub fragment: &'a str,
}

/// Splits a raw URI into zero-copy slices without allocations.
pub fn split_raw_uri(uri: &str) -> Result<RawUriParts<'_>, ProtocolError> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::EmptyInput);
    }
    let sep = trimmed.find("://").ok_or(ProtocolError::MissingScheme)?;
    let scheme = &trimmed[..sep];
    if scheme.is_empty() {
        return Err(ProtocolError::MissingScheme);
    }
    let after_scheme = &trimmed[sep + 3..];

    let (before_frag, fragment) = match after_scheme.find('#') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx + 1..]),
        None => (after_scheme, ""),
    };
    let (before_query, query) = match before_frag.find('?') {
        Some(idx) => (&before_frag[..idx], &before_frag[idx + 1..]),
        None => (before_frag, ""),
    };
    let (authority, path) = match before_query.find('/') {
        Some(idx) => (&before_query[..idx], &before_query[idx..]),
        None => (before_query, ""),
    };
    let (userinfo, host_port) = match authority.rfind('@') {
        Some(idx) => (Some(&authority[..idx]), &authority[idx + 1..]),
        None => (None, authority),
    };

    Ok(RawUriParts {
        scheme,
        authority,
        userinfo,
        host_port,
        path,
        query,
        fragment,
    })
}

/// Parses `host:port` supporting IPv6 bracket notation (`[::1]:443`), IPv4, and domains.
pub fn parse_host_port(input: &str) -> Result<(String, u16), ProtocolError> {
    parse_host_port_opt_default(input, None)
}

/// Like [`parse_host_port`], optionally applying `default_port` when `:port` is omitted.
pub fn parse_host_port_opt_default(
    input: &str,
    default_port: Option<u16>,
) -> Result<(String, u16), ProtocolError> {
    let s = input.trim();
    if s.is_empty() {
        return Err(ProtocolError::InvalidHostPort);
    }
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find(']').ok_or(ProtocolError::InvalidHostPort)?;
        let h = &rest[..close];
        if h.parse::<Ipv6Addr>().is_err() {
            return Err(ProtocolError::InvalidHostPort);
        }
        let tail = &rest[close + 1..];
        let p = if tail.is_empty() {
            default_port.ok_or(ProtocolError::InvalidHostPort)?
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_nonzero_port(port_str)?
        } else {
            return Err(ProtocolError::InvalidHostPort);
        };
        return Ok((h.to_owned(), p));
    } else if let Some(colon) = s.rfind(':') {
        let h = &s[..colon];
        if h.is_empty() || h.contains(':') {
            return Err(ProtocolError::InvalidHostPort);
        }
        let p = parse_nonzero_port(&s[colon + 1..])?;
        (h, p)
    } else {
        let p = default_port.ok_or(ProtocolError::InvalidHostPort)?;
        (s, p)
    };

    if !is_valid_host_chars(host) {
        return Err(ProtocolError::InvalidHostPort);
    }
    Ok((host.to_owned(), port))
}

#[inline]
fn parse_nonzero_port(s: &str) -> Result<u16, ProtocolError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::InvalidHostPort);
    }
    let port = s.parse::<u16>().map_err(|_| ProtocolError::InvalidHostPort)?;
    if port == 0 {
        return Err(ProtocolError::InvalidHostPort);
    }
    Ok(port)
}

#[inline]
pub(crate) fn is_valid_host_chars(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}
