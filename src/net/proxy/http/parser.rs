//! Zero-copy HTTP `CONNECT` and plain HTTP proxy request line parser.

pub use crate::net::proxy::http::scan::find_header_end;

use crate::net::proxy::addr::TargetAddr;
use crate::net::proxy::error::ProxyError;
use crate::net::proxy::http::scan::{
    find_crlf, is_valid_token, scan_headers_strict, split_byte, validate_crlf_strict,
};

/// Parsed HTTP method token (zero-copy slice for uncommon verbs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod<'a> {
    Connect, Get, Post, Put, Delete, Head, Options, Patch, Other(&'a [u8]),
}

/// Zero-copy view of a parsed HTTP proxy request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProxyReq<'a> {
    pub method: HttpMethod<'a>,
    pub target: TargetAddr,
    pub path: &'a [u8],
    pub version: &'a [u8],
    pub head_len: usize,
}

/// Parses an HTTP `CONNECT host:port HTTP/1.1` or plain HTTP proxy request.
pub fn parse_http_request(buf: &[u8]) -> Result<HttpProxyReq<'_>, ProxyError> {
    if buf.is_empty() {
        return Err(ProxyError::UnexpectedEof);
    }
    let head_len = find_header_end(buf).unwrap_or(buf.len());
    let head = &buf[..head_len];
    if !validate_crlf_strict(head) {
        return Err(ProxyError::MalformedRequest);
    }
    let (line, headers) = match find_crlf(head) {
        Some(pos) => (&head[..pos], &head[pos + 2..]),
        None => (head, &b""[..]),
    };
    let (m_raw, rest) = split_byte(line, b' ').ok_or(ProxyError::MalformedRequest)?;
    let (uri, ver) = split_byte(rest, b' ').ok_or(ProxyError::MalformedRequest)?;
    if !is_valid_token(m_raw) || uri.is_empty() || uri.iter().any(|&b| b < 0x21 || b == 0x7F) {
        return Err(ProxyError::MalformedRequest);
    }
    if ver != b"HTTP/1.1" && ver != b"HTTP/1.0" {
        return Err(ProxyError::MalformedRequest);
    }
    let host_hdr = scan_headers_strict(headers)?;

    let method = match m_raw {
        b"CONNECT" => HttpMethod::Connect,
        b"GET" => HttpMethod::Get,
        b"POST" => HttpMethod::Post,
        b"PUT" => HttpMethod::Put,
        b"DELETE" => HttpMethod::Delete,
        b"HEAD" => HttpMethod::Head,
        b"OPTIONS" => HttpMethod::Options,
        b"PATCH" => HttpMethod::Patch,
        other => HttpMethod::Other(other),
    };

    let (target, path) = if method == HttpMethod::Connect {
        let auth = core::str::from_utf8(uri).map_err(|_| ProxyError::MalformedRequest)?;
        if auth.contains('/') || auth.contains('@') {
            return Err(ProxyError::MalformedRequest);
        }
        let target = TargetAddr::parse_authority(auth, None)?;
        if let Some(h) = host_hdr {
            verify_host_matches(h, &target, target.port())?;
        }
        (target, &b""[..])
    } else {
        parse_plain_http_target(uri, host_hdr)?
    };

    Ok(HttpProxyReq { method, target, path, version: ver, head_len })
}

fn parse_plain_http_target<'a>(
    uri: &'a [u8],
    host_hdr: Option<&'a [u8]>,
) -> Result<(TargetAddr, &'a [u8]), ProxyError> {
    let stripped = if uri.len() >= 7 && uri[..7].eq_ignore_ascii_case(b"http://") {
        Some((&uri[7..], 80u16))
    } else if uri.len() >= 8 && uri[..8].eq_ignore_ascii_case(b"https://") {
        Some((&uri[8..], 443u16))
    } else {
        None
    };
    if let Some((rest, def_port)) = stripped {
        let (auth_b, path) = match rest.iter().position(|&b| b == b'/' || b == b'?') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, &b"/"[..]),
        };
        let auth = core::str::from_utf8(auth_b).map_err(|_| ProxyError::MalformedRequest)?;
        let target = TargetAddr::parse_authority(auth, Some(def_port))?;
        if let Some(h) = host_hdr {
            verify_host_matches(h, &target, def_port)?;
        }
        return Ok((target, path));
    }
    if uri.starts_with(b"/") {
        let host = host_hdr.ok_or(ProxyError::MalformedRequest)?;
        let hstr = core::str::from_utf8(host).map_err(|_| ProxyError::MalformedRequest)?;
        return Ok((TargetAddr::parse_authority(hstr, Some(80))?, uri));
    }
    Err(ProxyError::MalformedRequest)
}

fn verify_host_matches(host_hdr: &[u8], target: &TargetAddr, def_port: u16) -> Result<(), ProxyError> {
    let hstr = core::str::from_utf8(host_hdr).map_err(|_| ProxyError::MalformedRequest)?;
    let parsed = TargetAddr::parse_authority(hstr, Some(def_port))?;
    let host_eq = match (&parsed, target) {
        (TargetAddr::Ipv4(a, _), TargetAddr::Ipv4(b, _)) => a == b,
        (TargetAddr::Ipv6(a, _), TargetAddr::Ipv6(b, _)) => a == b,
        (TargetAddr::Domain(a, _), TargetAddr::Domain(b, _)) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    let explicit_port = if let Some(rest) = hstr.strip_prefix('[') {
        rest.find(']').map_or(false, |idx| rest[idx + 1..].starts_with(':'))
    } else {
        hstr.contains(':')
    };
    if !host_eq || (explicit_port && parsed.port() != target.port()) {
        return Err(ProxyError::MalformedRequest);
    }
    Ok(())
}
