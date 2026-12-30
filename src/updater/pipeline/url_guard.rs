//! Strict HTTPS + allowlisted host URL validator (zero HTTP downgrade or path traversal).

use crate::updater::error::UpdateError;
use crate::updater::manifest::format::MAX_URL_LEN;
use crate::updater::pipeline::state::UpdateTrustAnchor;

/// Borrowed components of a validated `https://` URL targeting an allowlisted host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedHttpsUrl<'a> {
    pub host: &'a str,
    pub port: u16,
    pub path_and_query: &'a str,
}

/// Validates that `url` strictly uses `https://` (port 443), targets a host in
/// `trust.allowed_hosts`, and contains zero control chars, userinfo, or traversal escapes.
pub fn validate_https_url<'a>(
    url: &'a str,
    trust: &UpdateTrustAnchor,
) -> Result<ValidatedHttpsUrl<'a>, UpdateError> {
    if url.is_empty() || url.len() > MAX_URL_LEN {
        return Err(UpdateError::DisallowedUrl("URL length out of bounds"));
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or(UpdateError::DisallowedUrl("only https:// URLs are permitted"))?;
    if url.bytes().any(|b| {
        b <= 0x20 || b >= 0x7f || matches!(b, b'\\' | b'@' | b'#' | b'[' | b']')
    }) {
        return Err(UpdateError::DisallowedUrl("disallowed character in URL"));
    }

    let slash = rest
        .find('/')
        .ok_or(UpdateError::DisallowedUrl("missing HTTPS request path"))?;
    let authority = &rest[..slash];
    let path_and_query = &rest[slash..];
    if authority.is_empty() || path_and_query.len() <= 1 {
        return Err(UpdateError::DisallowedUrl("missing authority or resource path"));
    }

    let (host, port) = split_authority(authority)?;
    if !is_valid_dns_host(host) {
        return Err(UpdateError::DisallowedUrl("malformed HTTPS hostname"));
    }
    if !trust.is_host_allowed(host) {
        return Err(UpdateError::DisallowedUrl("host is not in trust anchor allowlist"));
    }

    let (path_only, query_opt) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    if path_only.len() <= 1 || has_bad_percent(path_only, true) {
        return Err(UpdateError::DisallowedUrl("encoded traversal or empty path rejected"));
    }
    if query_opt.is_some_and(|q| has_bad_percent(q, false)) {
        return Err(UpdateError::DisallowedUrl("invalid or control percent-escape in query"));
    }
    for seg in path_only[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(UpdateError::DisallowedUrl("invalid or traversal path segment"));
        }
    }

    Ok(ValidatedHttpsUrl { host, port, path_and_query })
}

fn split_authority(authority: &str) -> Result<(&str, u16), UpdateError> {
    if let Some((host, port_str)) = authority.split_once(':') {
        if port_str != "443" {
            return Err(UpdateError::DisallowedUrl("only HTTPS port 443 is permitted"));
        }
        Ok((host, 443))
    } else {
        Ok((authority, 443))
    }
}

fn is_valid_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn has_bad_percent(s: &str, block_path_chars: bool) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() { return true; }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return true;
            };
            let d = (hi << 4) | lo;
            let bad_path = block_path_chars && matches!(d, b'.' | b'/' | b'\\' | b'@' | b'#');
            if d < 0x20 || d == 0x7f || bad_path { return true; }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
