//! SSRF URL and IP literal validation guards for subscription fetchers and Xray probes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use crate::protocol::error::ProtocolError;

const MAX_URL_LEN: usize = 2048;

/// Returns `true` only if `ip` is globally routable (rejects loopback, RFC1918, CGNAT,
/// link-local/IMDS, 192.0.0.0/24, TEST-NET-1/2/3, 6to4 relay 192.88.99.0/24, 198.18.0.0/15,
/// multicast, reserved, ULA, `s[0] < 0x2000`, NAT64, SIIT, discard, 6to4, Teredo, docs,
/// benchmarking `2001:2::/48`, ORCHID `2001:10::/28` & `2001:20::/28`, `3fff::/20`, `5f00::/16`).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() { return is_public_v4(v4); }
            let s = v6.segments();
            let hi = s[0];
            if hi < 0x2000
                || (hi == 0x0064 && s[1] == 0xff9b)
                || s[..5] == [0, 0, 0, 0, 0xffff]
                || (hi == 0x0100 && s[1..4] == [0; 3])
                || hi == 0x2002
                || (hi == 0x2001 && (s[1] == 0x0000 || s[1] == 0x0db8))
                || (hi == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000)
                || (hi == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020))
                || (hi == 0x3fff && (s[1] & 0xf000) == 0x0000)
                || hi == 0x5f00
            {
                return false;
            }
            !((hi & 0xfe00) == 0xfc00 || (hi & 0xffc0) == 0xfe80
                || (hi & 0xffc0) == 0xfec0 || (hi & 0xff00) == 0xff00)
        }
    }
}

#[inline]
fn is_public_v4(v4: Ipv4Addr) -> bool {
    let (a, b, c) = (v4.octets()[0], v4.octets()[1], v4.octets()[2]);
    !(a == 0 || a == 10 || (a == 100 && (b & 0xC0) == 64) || a == 127
        || (a == 169 && b == 254) || (a == 172 && (b & 0xF0) == 16)
        || (a == 192 && ((b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99) || b == 168))
        || (a == 198 && ((b & 0xFE) == 18 || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113) || a >= 224)
}

/// Returns `false` if `host` is single-label (`localhost`, `metadata`, `redis`),
/// `*.localhost`, `*.local`, `*.internal`, has multiple trailing dots (`a.com..`),
/// a non-public `IpAddr`, an ambiguous numeric/octal/hex IPv4 literal, or non-LDH hostname.
pub fn is_public_host_literal(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return !inner.contains('%')
            && inner.parse::<Ipv6Addr>().ok().is_some_and(|v6| is_public_ip(IpAddr::V6(v6)));
    }
    let h = host.strip_suffix('.').unwrap_or(host);
    if h.is_empty() || h.starts_with('.') || h.ends_with('.') || h.contains("..") || h.contains('%') {
        return false;
    }
    let low = h.to_ascii_lowercase();
    if let Ok(ip) = low.parse::<IpAddr>() { return is_public_ip(ip); }
    if !low.contains('.') || !low.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') {
        return false;
    }
    if low == "localhost" || low.ends_with(".localhost")
        || low.ends_with(".local") || low.ends_with(".internal") { return false; }
    !low.split('.').all(|seg| {
        !seg.is_empty() && (seg.bytes().all(|b| b.is_ascii_digit())
            || (seg.len() > 2 && seg.starts_with("0x") && seg[2..].bytes().all(|b| b.is_ascii_hexdigit())))
    })
}

/// Resolves `(host, port)` and verifies EVERY returned address is globally routable.
pub fn resolve_and_check_public_ip(host: &str, port: u16) -> Result<Vec<SocketAddr>, ProtocolError> {
    if port == 0 { return Err(ProtocolError::InvalidHttp("invalid port for resolution")); }
    let clean = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return is_public_ip(ip)
            .then(|| vec![SocketAddr::new(ip, port)])
            .ok_or(ProtocolError::InvalidHttp("non-public IP blocked by SSRF policy"));
    }
    if !is_public_host_literal(host) { return Err(ProtocolError::InvalidHttp("host blocked by SSRF policy")); }
    let dns_host = clean.strip_suffix('.').unwrap_or(clean);
    let addrs: Vec<SocketAddr> = (dns_host, port)
        .to_socket_addrs().map_err(|e| ProtocolError::Io(format!("DNS resolve failed: {e}")))?.collect();
    if addrs.is_empty() { return Err(ProtocolError::Io("DNS resolve returned no addresses".into())); }
    if addrs.iter().any(|a| !is_public_ip(a.ip())) {
        return Err(ProtocolError::InvalidHttp("resolved non-public IP blocked by SSRF policy"));
    }
    Ok(addrs)
}

/// Validates a public `https://` URL: clean printable ASCII, `<= 2048` B, no `@` userinfo,
/// and rejects `localhost`/`*.local`/`*.internal`, single-label hosts, and non-public IP literals.
pub fn validate_public_https_url(raw: &str) -> Result<String, String> {
    let (s, b) = (raw.trim(), raw.trim().as_bytes());
    if b.len() <= 8 || b.len() > MAX_URL_LEN || !b[..8].eq_ignore_ascii_case(b"https://") {
        return Err("URL must use https:// and be <= 2048 bytes".into());
    }
    if !b.iter().all(|&c| (0x21..=0x7E).contains(&c) && c != b'\\') {
        return Err("URL contains forbidden whitespace, control, or backslash bytes".into());
    }
    let rest = &s[8..];
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    if auth.contains('@') { return Err("URL userinfo (@) is forbidden".into()); }
    let (host, _) = split_authority(auth, 443).ok_or_else(|| "invalid URL authority".to_owned())?;
    if host.starts_with('.') || !is_public_host_literal(host) {
        return Err(format!("non-public or forbidden host: {host}"));
    }
    Ok(format!("https://{rest}"))
}

/// Returns normalized lowercase `host:port` (default 443 for `https://`, 80 for `http://`).
pub fn extract_url_origin(raw: &str) -> Option<String> {
    let (s, b) = (raw.trim(), raw.trim().as_bytes());
    let (rest, def_port) = if b.len() > 8 && b[..8].eq_ignore_ascii_case(b"https://") { (&s[8..], 443) }
        else if b.len() > 7 && b[..7].eq_ignore_ascii_case(b"http://") { (&s[7..], 80) }
        else { return None; };
    let (host, port) = split_authority(rest.split(['/', '?', '#']).next().unwrap_or(""), def_port)?;
    let low = host.to_ascii_lowercase();
    Some(if low.contains(':') { format!("[{low}]:{port}") } else { format!("{low}:{port}") })
}

fn split_authority(auth: &str, default_port: u16) -> Option<(&str, u16)> {
    if auth.is_empty() || auth.contains('@') { return None; }
    if let Some(rest) = auth.strip_prefix('[') {
        let end = rest.find(']')?;
        let (host, tail) = (&rest[..end], &rest[end + 1..]);
        if host.is_empty() { return None; }
        if tail.is_empty() { return Some((host, default_port)); }
        let p = tail.strip_prefix(':')?;
        return p.bytes().all(|b| b.is_ascii_digit()).then(|| p.parse::<u16>().ok()).flatten().filter(|&n| n != 0).map(|n| (host, n));
    }
    if let Some((host, p)) = auth.split_once(':') {
        if host.is_empty() || host.contains(':') || !p.bytes().all(|b| b.is_ascii_digit()) { return None; }
        return p.parse::<u16>().ok().filter(|&n| n != 0).map(|n| (host, n));
    }
    Some((auth, default_port))
}

#[cfg(test)]
#[path = "ssrf_tests.rs"]
mod tests;
