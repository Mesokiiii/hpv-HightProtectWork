//! Pure-Rust HTTP/1.1 subscription request builder (with opt-in `X-HWID` / Remnawave
//! device headers) and generic bounded `Read + Write` fetcher.

use std::io::{Read, Write};

use crate::protocol::error::ProtocolError;
use crate::protocol::sub::http_parse::{parse_http_response, HttpResponseParts};
pub use crate::protocol::sub::url::{parse_http_url, ParsedHttpUrl};

/// Default HTTP `User-Agent` header for subscription fetches (strict `^Happ/` prefix).
pub const DEFAULT_SUB_UA: &str = "Happ/4.8.11";

/// Options controlling HTTP/1.1 subscription requests.
/// Privacy invariant: HWID and device metadata headers are strictly opt-in (`None` by default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionRequestOptions {
    pub user_agent: String,
    pub hwid: Option<String>,
    pub device_os: Option<String>,
    pub ver_os: Option<String>,
    pub device_model: Option<String>,
    pub extra_headers: Vec<(String, String)>,
    pub allow_insecure_http: bool,
}

impl SubscriptionRequestOptions {
    /// Returns subscription request options with strict `^Happ/` UA and privacy-safe `None` HWID fields.
    pub fn happ_compat() -> Self {
        Self::default()
    }
}

impl Default for SubscriptionRequestOptions {
    fn default() -> Self {
        Self {
            user_agent: DEFAULT_SUB_UA.to_owned(),
            hwid: None,
            device_os: None,
            ver_os: None,
            device_model: None,
            extra_headers: Vec::new(),
            allow_insecure_http: false,
        }
    }
}

/// Builds a hardened HTTP/1.1 `GET` request buffer, rejecting CR/LF header injection.
pub fn build_http11_get_request(
    url: &ParsedHttpUrl,
    opts: &SubscriptionRequestOptions,
) -> Result<Vec<u8>, ProtocolError> {
    if url.host.is_empty() || url.host.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err(ProtocolError::InvalidHttp("invalid HTTP host"));
    }
    if url.path_and_query.is_empty() || url.path_and_query.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err(ProtocolError::InvalidHttp("forbidden whitespace or control byte in path"));
    }
    check_header_value(&opts.user_agent)?;

    let host_hdr = url.host_header();
    let mut req = Vec::with_capacity(256);
    let _ = write!(
        req,
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n",
        url.path_and_query, host_hdr, opts.user_agent
    );

    for (hdr, val) in [
        ("X-HWID", &opts.hwid),
        ("X-Device-OS", &opts.device_os),
        ("X-Ver-OS", &opts.ver_os),
        ("X-Device-Model", &opts.device_model),
    ] {
        if let Some(v) = val.as_deref().filter(|s| !s.is_empty()) {
            check_header_value(v)?;
            let _ = write!(req, "{hdr}: {v}\r\n");
        }
    }
    for (k, v) in &opts.extra_headers {
        if k.is_empty() || !k.bytes().all(|b| b > 0x20 && b < 0x7F && b != b':') {
            return Err(ProtocolError::InvalidHttp("invalid HTTP header name"));
        }
        check_header_value(v)?;
        let _ = write!(req, "{k}: {v}\r\n");
    }
    req.extend_from_slice(b"\r\n");
    Ok(req)
}

/// Sends an HTTP/1.1 GET over any `Read + Write` stream (TCP or TLS) with a hard byte cap.
pub fn fetch_over_stream<S: Read + Write>(
    stream: &mut S,
    url: &ParsedHttpUrl,
    opts: &SubscriptionRequestOptions,
    max_bytes: usize,
) -> Result<HttpResponseParts, ProtocolError> {
    let req = build_http11_get_request(url, opts)?;
    stream
        .write_all(&req)
        .map_err(|e| ProtocolError::Io(e.to_string()))?;
    stream
        .flush()
        .map_err(|e| ProtocolError::Io(e.to_string()))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| ProtocolError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > max_bytes {
            return Err(ProtocolError::ResponseTooLarge);
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    parse_http_response(&raw)
}

#[inline]
pub(crate) fn check_header_value(s: &str) -> Result<(), ProtocolError> {
    if s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
        return Err(ProtocolError::InvalidHttp("forbidden control byte in header"));
    }
    Ok(())
}
