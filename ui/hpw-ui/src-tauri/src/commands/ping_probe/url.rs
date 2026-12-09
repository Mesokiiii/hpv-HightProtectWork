//! HTTP URLTest probe URL parser, request formatter, and HTTP status-line decoder.

/// Parsed HTTP probe target used for URLTest requests through Xray HTTP inbounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Default for ProbeUrl {
    fn default() -> Self {
        Self {
            host: "www.gstatic.com".to_owned(),
            port: 80,
            path: "/generate_204".to_owned(),
        }
    }
}

impl ProbeUrl {
    /// Parses a user-configured URL (e.g. `https://www.gstatic.com/generate_204`) into an
    /// HTTP probe target suitable for plain HTTP requests over an encrypted Xray tunnel.
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Self::default();
        }
        let (is_https, rest) = if let Some(r) = strip_ascii_prefix(trimmed, "https://") {
            (true, r)
        } else if let Some(r) = strip_ascii_prefix(trimmed, "http://") {
            (false, r)
        } else {
            (false, trimmed)
        };
        let (authority, path_raw) = match rest.find('/') {
            Some(pos) => (&rest[..pos], &rest[pos..]),
            None => (rest, "/generate_204"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Self::default();
        }
        let (host, port) = parse_authority(authority, is_https);
        if host.is_empty() {
            return Self::default();
        }
        let path = if path_raw.starts_with('/') {
            path_raw.to_owned()
        } else {
            format!("/{path_raw}")
        };
        Self { host, port, path }
    }

    /// Formats the HTTP/1.1 proxy request bytes sent to Xray's local HTTP inbound.
    pub fn build_http_proxy_request(&self) -> Vec<u8> {
        let authority = if self.port == 80 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        format!(
            "GET http://{authority}{} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.path
        )
        .into_bytes()
    }
}

fn strip_ascii_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_authority(authority: &str, was_https: bool) -> (String, u16) {
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            let host = authority[..=end].to_owned();
            let port = authority[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0 && !(was_https && p == 443))
                .unwrap_or(80);
            return (host, port);
        }
        return (String::new(), 80);
    }
    match authority.rsplit_once(':') {
        Some((h, p_str)) => {
            let port = p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0 && !(was_https && p == 443))
                .unwrap_or(80);
            (h.to_owned(), port)
        }
        None => (authority.to_owned(), 80),
    }
}

/// Parses an HTTP response status code (e.g. `HTTP/1.1 204 No Content` -> `Some(204)`).
pub fn parse_http_status(buf: &[u8]) -> Option<u16> {
    let line_end = buf.windows(2).position(|w| w == b"\r\n").unwrap_or(buf.len());
    let line = core::str::from_utf8(&buf[..line_end]).ok()?;
    let rest = line.strip_prefix("HTTP/1.1 ").or_else(|| line.strip_prefix("HTTP/1.0 "))?;
    let code_str = rest.split_whitespace().next()?;
    if code_str.len() != 3 {
        return None;
    }
    code_str.parse::<u16>().ok()
}
