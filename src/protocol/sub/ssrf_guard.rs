//! SSRF URL and IP literal validation guards for subscription fetchers and Xray probes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_URL_LEN: usize = 2048;

/// Returns `true` only if `ip` is globally routable (rejects loopback, RFC1918, CGNAT,
/// link-local/IMDS, 192.0.0.0/24, 198.18.0.0/15, multicast, reserved, ULA, `s[0] < 0x2000`
/// including NAT64 `64:ff9b::/32`, SIIT `::ffff:0:0:0/96`, discard `100::/64`, plus
/// 6to4 `2002::/16`, Teredo `2001::/32`, and docs `2001:db8::/32`).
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
    let [a, b, c, _] = v4.octets();
    !(a == 0 || a == 10 || (a == 100 && (b & 0xC0) == 64) || a == 127
        || (a == 169 && b == 254) || (a == 172 && (b & 0xF0) == 16)
        || (a == 192 && b == 0 && c == 0) || (a == 192 && b == 168)
        || (a == 198 && (b & 0xFE) == 18) || a >= 224)
}

/// Returns `false` if `host` is `localhost`, `*.localhost`, `*.local`, `*.internal`,
/// a non-public `IpAddr`, an ambiguous numeric/octal/hex IPv4 literal, or non-LDH hostname.
pub fn is_public_host_literal(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return !inner.contains('%') && inner.parse::<Ipv6Addr>().ok().is_some_and(|v6| is_public_ip(IpAddr::V6(v6)));
    }
    let h = host.trim_end_matches('.');
    if h.is_empty() || h.starts_with('.') || h.contains("..") || h.contains('%') { return false; }
    let low = h.to_ascii_lowercase();
    if let Ok(ip) = low.parse::<IpAddr>() { return is_public_ip(ip); }
    if !low.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') { return false; }
    if low == "localhost" || low.ends_with(".localhost")
        || low.ends_with(".local") || low.ends_with(".internal") { return false; }
    !low.split('.').all(|seg| {
        !seg.is_empty() && (seg.bytes().all(|b| b.is_ascii_digit())
            || (seg.len() > 2 && seg.starts_with("0x") && seg[2..].bytes().all(|b| b.is_ascii_hexdigit())))
    })
}

/// Validates a public `https://` URL: clean printable ASCII, `<= 2048` B, no `@` userinfo,
/// and rejects `localhost`/`*.local`/`*.internal` plus non-public IP literals.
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
        return Some((host, tail.strip_prefix(':')?.parse::<u16>().ok().filter(|&p| p != 0)?));
    }
    if let Some((host, p)) = auth.split_once(':') {
        if host.is_empty() || host.contains(':') { return None; }
        return Some((host, p.parse::<u16>().ok().filter(|&n| n != 0)?));
    }
    Some((auth, default_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guards_block_private_ips_and_accept_public_https() {
        for bad in ["0.0.0.1", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
            "172.16.0.1", "192.0.0.1", "192.168.1.1", "198.18.0.1", "198.19.255.1",
            "224.0.0.1", "240.0.0.1", "::", "::1", "fc00::1", "fe80::1", "ff02::1",
            "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0:1.1.1.1",
            "64:ff9b::1.1.1.1", "64:ff9b:1::1", "2002:7f00:1::1", "2001::1",
            "100::1", "2001:db8::1", "1000::1"] {
            assert!(!is_public_ip(bad.parse().unwrap()), "expected block for {bad}");
        }
        assert!(is_public_ip("1.1.1.1".parse().unwrap()) && is_public_ip("2606:4700::1111".parse().unwrap()));
        assert!(is_public_ip("::ffff:1.1.1.1".parse().unwrap()));
        for h in ["localhost", "a.localhost", "printer.local", "db.internal",
            "2130706433", "0x7f000001", "bad_host.example", "evil$host.com", "[example.com]"] {
            assert!(!is_public_host_literal(h), "expected host block for {h}");
        }
        assert_eq!(validate_public_https_url("HTTPS://sub.connecti24.info/tok").unwrap(), "https://sub.connecti24.info/tok");
        assert!(validate_public_https_url("https://u@sub.example/tok").is_err());
        assert_eq!(extract_url_origin("https://Sub.Example:443/x").as_deref(), Some("sub.example:443"));
    }
}
