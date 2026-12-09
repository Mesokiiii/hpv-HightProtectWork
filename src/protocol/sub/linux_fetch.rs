//! Native Linux subscription fetcher: pure-Rust TCP for `http://` and hardened stdin-config `curl` for `https://`.

use std::{fmt::Write as _, io::{Read, Write}, net::{TcpStream, ToSocketAddrs}, process::{Command, Stdio}, time::Duration};
use crate::protocol::error::ProtocolError;
use crate::protocol::sub::{
    fetcher::{fetch_over_stream, SubscriptionRequestOptions}, parser::parse_subscription_body,
    ssrf_guard::{extract_url_origin, validate_public_https_url},
    unwrap::{extract_html_redirector_sub_url, unwrap_subscription_input_url}, url::{parse_http_url, ParsedHttpUrl},
    winhttp_fetch::{
        build_validated_headers, extract_location_header, opts_for_redirect, parse_raw_headers_meta,
        resolve_redirect_target, strip_sensitive_headers, FetchedSubscription, DEFAULT_MAX_BODY_BYTES, MAX_REDIRECT_HOPS,
    },
};
use crate::protocol::uri::zeroize_bytes;

/// Maximum header budget added to the 4 MiB body cap for bounded `curl --dump-header -` reads.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
const TIMEOUT_SECS: u64 = 10;

/// Fetches and parses a subscription on Linux, unwrapping deep-links and following at most 1 HTML redirector.
pub fn fetch_linux_subscription(url: &str, opts: &SubscriptionRequestOptions) -> Result<FetchedSubscription, ProtocolError> {
    let normalized = unwrap_subscription_input_url(url);
    let (fetched, next_url) = fetch_linux_once(&normalized, opts)?;
    if fetched.profiles.is_empty() {
        if let Some(next) = next_url.filter(|u| u != &normalized) {
            return Ok(fetch_linux_once(&next, &opts_for_redirect(&normalized, &next, opts))?.0);
        }
    }
    Ok(fetched)
}

fn fetch_linux_once(url: &str, opts: &SubscriptionRequestOptions) -> Result<(FetchedSubscription, Option<String>), ProtocolError> {
    let parsed = parse_http_url(url)?;
    let headers = build_validated_headers(&parsed, opts)?;
    if !parsed.is_https { return fetch_plain_http(&parsed, opts); }
    validate_public_https_url(url).map_err(|_| ProtocolError::InvalidHttp("URL blocked by SSRF policy"))?;
    fetch_https_curl(parsed, url, opts, headers)
}

/// Builds strict argv `curl` flags (no `--location`, TLS >= 1.2, stdin `-K -` config).
pub fn build_curl_args() -> Vec<String> {
    ["--silent", "--show-error", "--proto", "=https", "--tlsv1.2", "--max-time", "10", "--max-filesize", "4194304", "--dump-header", "-", "-K", "-"]
        .into_iter().map(str::to_owned).collect()
}

/// Formats `url`, `user-agent`, and `header` lines for `curl -K -` stdin (keeps secrets out of argv).
pub fn build_curl_stdin_config(url: &str, user_agent: &str, headers: &[(String, String)]) -> Vec<u8> {
    let mut cfg = String::with_capacity(256);
    let _ = writeln!(cfg, "url = \"{}\"\nuser-agent = \"{}\"", esc_curl(url), esc_curl(user_agent));
    for (k, v) in headers { let _ = writeln!(cfg, "header = \"{}: {}\"", esc_curl(k), esc_curl(v)); }
    cfg.into_bytes()
}
fn esc_curl(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() { if c == '\\' || c == '"' { o.push('\\'); } o.push(c); }
    o
}

/// Splits `curl --dump-header -` output (skipping `1xx` interim blocks) into `(status, headers, body)`.
pub fn split_curl_headers_and_body(raw: &[u8]) -> Result<(u16, &str, &[u8]), ProtocolError> {
    let (mut rest, mut last) = (raw, None);
    loop {
        if !rest.starts_with(b"HTTP/") { return last.map(|(c, h)| (c, h, rest)).ok_or(ProtocolError::InvalidHttp("missing HTTP response header block")); }
        let (crlf, lf) = (rest.windows(4).position(|w| w == b"\r\n\r\n").map(|i| (i, 4)), rest.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)));
        let (pos, len) = match (crlf, lf) {
            (Some(a), Some(b)) if a.0 <= b.0 => a, (Some(_), Some(b)) => b,
            (Some(a), None) | (None, Some(a)) => a, (None, None) => return Err(ProtocolError::InvalidHttp("missing HTTP header terminator")),
        };
        let head = core::str::from_utf8(&rest[..pos]).map_err(|_| ProtocolError::InvalidHttp("non-UTF8 headers"))?;
        let mut p = head.lines().next().unwrap_or("").trim().split_ascii_whitespace();
        let code: u16 = p.next().filter(|s| s.starts_with("HTTP/")).and_then(|_| p.next()?.parse().ok()).ok_or(ProtocolError::InvalidHttp("invalid HTTP status line"))?;
        (rest, last) = (&rest[pos + len..], Some((code, head)));
        if !(100..200).contains(&code) { return Ok((code, head, rest)); }
    }
}

fn fetch_plain_http(parsed: &ParsedHttpUrl, opts: &SubscriptionRequestOptions) -> Result<(FetchedSubscription, Option<String>), ProtocolError> {
    let timeout = Duration::from_secs(TIMEOUT_SECS);
    let addrs = (parsed.host.as_str(), parsed.port).to_socket_addrs().map_err(|e| ProtocolError::Io(e.to_string()))?;
    let mut s = addrs.into_iter().find_map(|a| TcpStream::connect_timeout(&a, timeout).ok()).ok_or_else(|| ProtocolError::Io("TCP connect failed".into()))?;
    let _ = (s.set_read_timeout(Some(timeout)), s.set_write_timeout(Some(timeout)));
    let mut parts = fetch_over_stream(&mut s, parsed, opts, DEFAULT_MAX_BODY_BYTES + MAX_HEADER_BYTES)?;
    let outcome = if parts.body.len() > DEFAULT_MAX_BODY_BYTES { Err(ProtocolError::ResponseTooLarge) }
        else if !(200..300).contains(&parts.status_code) { Err(ProtocolError::Io(format!("HTTP status {}", parts.status_code))) }
        else { Ok(finish_body(parts.meta, parts.status_code, &parts.body)) };
    zeroize_bytes(&mut parts.body); outcome
}

fn fetch_https_curl(mut parsed: ParsedHttpUrl, orig_url: &str, opts: &SubscriptionRequestOptions, mut headers: Vec<(String, String)>) -> Result<(FetchedSubscription, Option<String>), ProtocolError> {
    let (orig_origin, args) = (extract_url_origin(orig_url), build_curl_args());
    for hop in 0..=MAX_REDIRECT_HOPS {
        let mut cfg = build_curl_stdin_config(&format!("https://{}{}", parsed.host_header(), parsed.path_and_query), &opts.user_agent, &headers);
        let mut child = Command::new("curl").args(&args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().map_err(|e| { zeroize_bytes(&mut cfg); ProtocolError::Io(format!("curl spawn failed: {e}")) })?;
        if let Some(mut stdin) = child.stdin.take() { let _ = stdin.write_all(&cfg); }
        zeroize_bytes(&mut cfg);
        let mut stdout = child.stdout.take().ok_or_else(|| ProtocolError::Io("curl stdout unavailable".into()))?;
        let mut raw = match read_bounded(&mut stdout, DEFAULT_MAX_BODY_BYTES + MAX_HEADER_BYTES) { Ok(b) => b, Err(e) => { let _ = (child.kill(), child.wait()); return Err(e); } };
        let mut err_buf = Vec::new();
        if let Some(stderr) = child.stderr.take() { let _ = stderr.take(4096).read_to_end(&mut err_buf); }
        let status = child.wait().map_err(|e| { zeroize_bytes(&mut raw); ProtocolError::Io(format!("curl wait failed: {e}")) })?;
        let step = match split_curl_headers_and_body(&raw) {
            Ok((code, head, _)) if matches!(code, 301 | 302 | 303 | 307 | 308) => if hop == MAX_REDIRECT_HOPS { Err(ProtocolError::Io("too many HTTP redirects".into())) }
                else { extract_location_header(head).ok_or_else(|| ProtocolError::Io(format!("HTTP {code} missing Location"))).and_then(|l| resolve_redirect_target(&parsed, l)).map(Err) }
            Ok((_, _, body)) if body.len() > DEFAULT_MAX_BODY_BYTES => Err(ProtocolError::ResponseTooLarge),
            Ok((code, _, _)) if !(200..300).contains(&code) || !status.success() => Err(ProtocolError::Io(format!("HTTP status {code}"))),
            Ok((code, head, body)) => Ok(Ok(finish_body(parse_raw_headers_meta(head), code, body))),
            Err(_) => { let m = String::from_utf8_lossy(&err_buf).trim().to_owned(); Err(ProtocolError::Io(if m.is_empty() { format!("curl failed: {status}") } else { m })) }
        };
        zeroize_bytes(&mut raw);
        match step? {
            Ok(done) => return Ok(done),
            Err(next) => { if extract_url_origin(&next) != orig_origin { strip_sensitive_headers(&mut headers); } parsed = parse_http_url(&next)?; }
        }
    }
    Err(ProtocolError::Io("too many HTTP redirects".into()))
}

fn finish_body(meta: crate::protocol::sub::headers::SubscriptionMeta, status_code: u16, body: &[u8]) -> (FetchedSubscription, Option<String>) {
    let profiles = parse_subscription_body(body);
    let next = if profiles.is_empty() { extract_html_redirector_sub_url(body) } else { None };
    (FetchedSubscription { meta, profiles, status_code }, next)
}
fn read_bounded<R: Read>(r: &mut R, limit: usize) -> Result<Vec<u8>, ProtocolError> {
    let (mut out, mut chunk) = (Vec::new(), [0u8; 4096]);
    loop {
        let n = r.read(&mut chunk).map_err(|e| ProtocolError::Io(e.to_string()))?;
        if n == 0 { zeroize_bytes(&mut chunk); return Ok(out); }
        if out.len().saturating_add(n) > limit { zeroize_bytes(&mut out); zeroize_bytes(&mut chunk); return Err(ProtocolError::ResponseTooLarge); }
        out.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn splits_headers_and_builds_stdin_config_without_argv_leaks() {
        let (code, head, body) = split_curl_headers_and_body(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\nProfile-Title: base64:TGludXg=\r\n\r\nHTTP/kept\nvless://t").unwrap();
        assert_eq!((code, body, parse_raw_headers_meta(head).profile_title.as_deref()), (200, &b"HTTP/kept\nvless://t"[..], Some("Linux")));
        assert_eq!(split_curl_headers_and_body(b"HTTP/1.1 302\r\nLocation: /x\r\n\r\nHTTP/1.1 200\r\n\r\n").unwrap().0, 302);
        let args = build_curl_args();
        assert!(args.iter().any(|a| a == "--tlsv1.2") && args.windows(2).any(|w| w == ["-K", "-"]) && !args.iter().any(|a| a == "--location" || a == "--max-redirs"));
        let opts = SubscriptionRequestOptions { user_agent: "hpw/1".into(), hwid: Some("dev1".into()), ..Default::default() };
        let parsed = parse_http_url("https://sub.example.com/feed?k=1").unwrap();
        let cfg = String::from_utf8(build_curl_stdin_config("https://sub.example.com/feed?k=1", &opts.user_agent, &build_validated_headers(&parsed, &opts).unwrap())).unwrap();
        assert!(cfg.contains("url = \"https://sub.example.com/feed?k=1\"") && cfg.contains("header = \"X-HWID: dev1\""));
        assert!(matches!(fetch_linux_subscription("https://127.0.0.1/s", &opts), Err(ProtocolError::InvalidHttp(_))));
    }
}
