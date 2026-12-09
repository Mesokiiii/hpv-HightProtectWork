//! Pure-Rust HTTP/HTTPS URL parser for subscription endpoints.

use crate::protocol::error::ProtocolError;
use crate::protocol::uri::{ascii_eq_ignore_case, parse_host_port_opt_default};

/// Parsed HTTP/HTTPS endpoint for subscription fetching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedHttpUrl {
    /// Formats the HTTP/1.1 `Host` header value (omitting default 80/443, bracketing IPv6).
    pub fn host_header(&self) -> String {
        let default_port = if self.is_https { 443 } else { 80 };
        if self.host.contains(':') {
            if self.port == default_port {
                format!("[{}]", self.host)
            } else {
                format!("[{}]:{}", self.host, self.port)
            }
        } else if self.port == default_port {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Parses an `http://` or `https://` URL (supporting IPv6 brackets and default ports).
pub fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, ProtocolError> {
    let trimmed = url.trim();
    let sep = trimmed.find("://").ok_or(ProtocolError::MissingScheme)?;
    let scheme = &trimmed[..sep];
    let is_https = if ascii_eq_ignore_case(scheme, "https") {
        true
    } else if ascii_eq_ignore_case(scheme, "http") {
        false
    } else {
        return Err(ProtocolError::UnsupportedScheme(scheme.to_owned()));
    };

    let after = &trimmed[sep + 3..];
    let before_frag = match after.find('#') {
        Some(idx) => &after[..idx],
        None => after,
    };
    let (authority, path_and_query) = match before_frag.find(['/', '?']) {
        Some(idx) if before_frag.as_bytes()[idx] == b'/' => {
            (&before_frag[..idx], before_frag[idx..].to_owned())
        }
        Some(idx) => (&before_frag[..idx], format!("/{}", &before_frag[idx..])),
        None => (before_frag, "/".to_owned()),
    };

    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = parse_host_port_opt_default(authority, Some(default_port))?;
    Ok(ParsedHttpUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}
