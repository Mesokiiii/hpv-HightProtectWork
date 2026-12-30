//! HTTP/HTTPS URLTest probe URL parser, request formatter, and HTTP status-line decoder.

use new_hpw::protocol::sub::ssrf_guard::is_public_host_literal;

/// Parsed probe target used for URLTest requests through Xray HTTP inbounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub is_https: bool,
}

impl Default for ProbeUrl {
    fn default() -> Self {
        Self {
            host: "www.gstatic.com".to_owned(),
            port: 443,
            path: "/generate_204".to_owned(),
            is_https: true,
        }
    }
}

impl ProbeUrl {
    /// Strictly validates and parses a probe URL, preserving `https://` and rejecting SSRF hosts.
    pub fn parse_strict(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let no_frag = trimmed.split('#').next().unwrap_or(trimmed);
        if no_frag.is_empty() || no_frag.len() > 512 {
            return Err("probeUrl length must be 1..=512 bytes".to_owned());
        }
        if no_frag.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'\\') {
            return Err("probeUrl contains forbidden whitespace or control characters".to_owned());
        }
        let (is_https, rest) = if let Some(r) = strip_ascii_prefix(no_frag, "https://") {
            (true, r)
        } else if let Some(r) = strip_ascii_prefix(no_frag, "http://") {
            (false, r)
        } else {
            return Err("probeUrl must start with https:// or http://".to_owned());
        };
        let split_pos = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = (&rest[..split_pos], &rest[split_pos..]);
        if authority.is_empty() || authority.contains('@') {
            return Err("probeUrl authority invalid or contains userinfo (@)".to_owned());
        }
        let default_port = if is_https { 443 } else { 80 };
        let (host, port) = parse_authority(authority, default_port)?;
        if !is_public_host_literal(&host) {
            return Err(format!("probeUrl host is forbidden or non-public: {host}"));
        }
        let path = if tail.is_empty() {
            "/generate_204".to_owned()
        } else if tail.starts_with('/') {
            tail.to_owned()
        } else {
            format!("/{tail}")
        };
        Ok(Self { host, port, path, is_https })
    }

    /// Parses a user-configured URL, falling back to [`Self::default`] on invalid input.
    pub fn parse(raw: &str) -> Self {
        Self::parse_strict(raw).unwrap_or_default()
    }

    /// Formats the proxy request sent to Xray's local HTTP inbound without downgrading HTTPS.
    pub fn build_http_proxy_request(&self) -> Vec<u8> {
        let default_port = if self.is_https { 443 } else { 80 };
        let authority = if self.port == default_port {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        if self.is_https {
            let connect_auth = format!("{}:{}", self.host, self.port);
            return format!(
                "CONNECT {connect_auth} HTTP/1.1\r\nHost: {connect_auth}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes();
        }
        format!(
            "GET http://{authority}{} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.path
        )
        .into_bytes()
    }
}

/// Validates a configured `probeUrl` string against scheme, syntax, and SSRF rules.
pub fn validate_probe_url(raw: &str) -> Result<(), String> {
    ProbeUrl::parse_strict(raw).map(|_| ())
}

fn strip_ascii_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let (sb, pb) = (s.as_bytes(), prefix.as_bytes());
    (sb.len() >= pb.len() && sb[..pb.len()].eq_ignore_ascii_case(pb)).then(|| &s[pb.len()..])
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or_else(|| "unterminated IPv6 host".to_owned())?;
        let host = authority[..=end].to_owned();
        let tail = &authority[end + 1..];
        if tail.is_empty() {
            return Ok((host, default_port));
        }
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| "invalid probeUrl port".to_owned())?;
        return Ok((host, port));
    }
    match authority.split_once(':') {
        Some((h, p_str)) if !h.is_empty() && !p_str.contains(':') => {
            let port = p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| "invalid probeUrl port".to_owned())?;
            Ok((h.to_owned(), port))
        }
        Some(_) => Err("invalid probeUrl host:port".to_owned()),
        None => Ok((authority.to_owned(), default_port)),
    }
}

/// Parses an HTTP response status code (e.g. `HTTP/1.1 204 No Content` -> `Some(204)`).
pub fn parse_http_status(buf: &[u8]) -> Option<u16> {
    let line_end = buf.windows(2).position(|w| w == b"\r\n").unwrap_or(buf.len());
    let line = core::str::from_utf8(&buf[..line_end]).ok()?;
    let rest = line.strip_prefix("HTTP/1.1 ").or_else(|| line.strip_prefix("HTTP/1.0 "))?;
    let code_str = rest.split_whitespace().next()?;
    (code_str.len() == 3).then(|| code_str.parse::<u16>().ok()).flatten()
}
