//! Native Windows WinHTTP TLS 1.2/1.3 HTTPS subscription fetcher with SSRF-guarded redirects.

#[cfg(not(target_os = "linux"))]
use crate::os::win32::ffi::{constants::ERROR_MORE_DATA, winhttp::winhttp_get};
use crate::protocol::error::ProtocolError;
use crate::protocol::sub::{
    fetcher::SubscriptionRequestOptions, headers::SubscriptionMeta, headers_meta::sanitize_theme_url,
    ssrf_guard::{extract_url_origin, validate_public_https_url}, unwrap::unwrap_subscription_input_url, url::ParsedHttpUrl,
};
#[cfg(not(target_os = "linux"))]
use crate::protocol::sub::{parser::parse_subscription_body, unwrap::extract_html_redirector_sub_url, url::parse_http_url};
#[cfg(not(target_os = "linux"))]
use crate::protocol::uri::zeroize_bytes;
use crate::protocol::uri::ServerProfile;

/// Default WinHTTP timeout (10 s), max body cap (4 MiB), and max redirect hops (3).
pub const DEFAULT_TIMEOUT_MS: i32 = 10_000;
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_REDIRECT_HOPS: usize = 3;

/// Decoded subscription response produced by [`fetch_https_subscription`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedSubscription { pub meta: SubscriptionMeta, pub profiles: Vec<ServerProfile>, pub status_code: u16 }

#[cfg(target_os = "linux")]
pub fn fetch_https_subscription(url: &str, opts: &SubscriptionRequestOptions) -> Result<FetchedSubscription, ProtocolError> {
    super::linux_fetch::fetch_linux_subscription(url, opts)
}

/// Fetches a subscription via WinHTTP (TLS 1.2/1.3), validating up to 3 redirect hops against SSRF.
#[cfg(not(target_os = "linux"))]
pub fn fetch_https_subscription(url: &str, opts: &SubscriptionRequestOptions) -> Result<FetchedSubscription, ProtocolError> {
    let normalized = unwrap_subscription_input_url(url);
    let (fetched, next_url) = fetch_winhttp_once(&normalized, opts)?;
    if fetched.profiles.is_empty() {
        if let Some(next) = next_url.filter(|u| u != &normalized) { return Ok(fetch_winhttp_once(&next, &opts_for_redirect(&normalized, &next, opts))?.0); }
    }
    Ok(fetched)
}

/// Fetches a subscription and falls back cleanly to a validated `https://` `fallback_url` on error.
pub fn fetch_https_subscription_with_fallback(url: &str, fallback_url: Option<&str>, opts: &SubscriptionRequestOptions) -> Result<FetchedSubscription, ProtocolError> {
    fetch_https_subscription(url, opts).or_else(|primary_err| {
        let primary = unwrap_subscription_input_url(url);
        match fallback_url.and_then(|u| sanitize_theme_url(&unwrap_subscription_input_url(u))).filter(|u| u != &primary) {
            Some(fb) => fetch_https_subscription(&fb, opts), None => Err(primary_err),
        }
    })
}

#[cfg(not(target_os = "linux"))]
fn fetch_winhttp_once(url: &str, opts: &SubscriptionRequestOptions) -> Result<(FetchedSubscription, Option<String>), ProtocolError> {
    let mut parsed = parse_http_url(url)?;
    if parsed.is_https { validate_public_https_url(url).map_err(|_| ProtocolError::InvalidHttp("URL blocked by SSRF policy"))?; }
    let (orig_origin, mut headers) = (extract_url_origin(url), build_validated_headers(&parsed, opts)?);
    for hop in 0..=MAX_REDIRECT_HOPS {
        let mut resp = winhttp_get(&parsed.host, parsed.port, &parsed.path_and_query, parsed.is_https,
            &opts.user_agent, &headers, DEFAULT_TIMEOUT_MS, DEFAULT_MAX_BODY_BYTES)
            .map_err(|e| if e.code() == ERROR_MORE_DATA { ProtocolError::ResponseTooLarge } else { ProtocolError::Io(format!("winhttp request failed: {e}")) })?;
        if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
            zeroize_bytes(&mut resp.body);
            if hop == MAX_REDIRECT_HOPS { return Err(ProtocolError::Io("too many HTTP redirects".into())); }
            let loc = extract_location_header(&resp.raw_headers).ok_or_else(|| ProtocolError::Io(format!("HTTP {} missing Location", resp.status_code)))?;
            let next = resolve_redirect_target(&parsed, loc)?;
            if extract_url_origin(&next) != orig_origin { strip_sensitive_headers(&mut headers); }
            parsed = parse_http_url(&next)?;
            continue;
        }
        if !(200..300).contains(&resp.status_code) { zeroize_bytes(&mut resp.body); return Err(ProtocolError::Io(format!("HTTP status {}", resp.status_code))); }
        let (meta, profiles) = (parse_raw_headers_meta(&resp.raw_headers), parse_subscription_body(&resp.body));
        let next = if profiles.is_empty() { extract_html_redirector_sub_url(&resp.body) } else { None };
        zeroize_bytes(&mut resp.body);
        return Ok((FetchedSubscription { meta, profiles, status_code: resp.status_code }, next));
    }
    Err(ProtocolError::Io("too many HTTP redirects".into()))
}

pub(super) fn extract_location_header(raw_headers: &str) -> Option<&str> {
    raw_headers.split('\n').find_map(|l| l.trim().split_once(':').and_then(|(k, v)| k.trim().eq_ignore_ascii_case("location").then(|| v.trim()).filter(|s| !s.is_empty())))
}
pub(super) fn resolve_redirect_target(cur: &ParsedHttpUrl, raw_loc: &str) -> Result<String, ProtocolError> {
    let loc = raw_loc.trim();
    let cand = if loc.starts_with("//") { format!("https:{loc}") }
        else if loc.starts_with('/') && cur.is_https { format!("https://{}{loc}", cur.host_header()) }
        else if !has_uri_scheme(loc) && cur.is_https {
            let cur_path = cur.path_and_query.split(['?', '#']).next().unwrap_or("/");
            if loc.starts_with('?') { format!("https://{}{cur_path}{loc}", cur.host_header()) }
            else if loc.starts_with('#') { format!("https://{}{}{loc}", cur.host_header(), cur.path_and_query) }
            else { format!("https://{}{}{loc}", cur.host_header(), cur_path.rfind('/').map_or("/", |i| &cur_path[..=i])) }
        } else { loc.to_owned() };
    validate_public_https_url(&cand).map_err(|_| ProtocolError::InvalidHttp("redirect target blocked by SSRF policy"))
}
pub(super) fn strip_sensitive_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(k, _)| { let l = k.to_ascii_lowercase(); !(matches!(l.as_str(), "x-hwid" | "x-ver-os" | "authorization" | "proxy-authorization" | "cookie") || l.starts_with("x-device-") || l.starts_with("x-hpw-")) });
}
pub(super) fn opts_for_redirect(orig: &str, next: &str, opts: &SubscriptionRequestOptions) -> SubscriptionRequestOptions {
    let mut out = opts.clone();
    if extract_url_origin(orig) != extract_url_origin(next) { (out.hwid, out.device_os, out.ver_os, out.device_model) = (None, None, None, None); strip_sensitive_headers(&mut out.extra_headers); }
    out
}
/// Extracts [`SubscriptionMeta`] from a raw CRLF-delimited HTTP response header block.
pub fn parse_raw_headers_meta(raw_headers: &str) -> SubscriptionMeta {
    let mut meta = SubscriptionMeta::default();
    for line in raw_headers.split('\n').map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("HTTP/")) { if let Some((k, v)) = line.split_once(':') { meta.apply_header(k, v); } }
    meta
}
pub(crate) fn build_validated_headers(parsed: &ParsedHttpUrl, opts: &SubscriptionRequestOptions) -> Result<Vec<(String, String)>, ProtocolError> {
    check_no_crlf(&parsed.host)?; check_no_crlf(&parsed.path_and_query)?; check_no_crlf(&opts.user_agent)?;
    let mut out = vec![("Accept".to_owned(), "*/*".to_owned())];
    for (hdr, val) in [("X-HWID", &opts.hwid), ("X-Device-OS", &opts.device_os), ("X-Ver-OS", &opts.ver_os), ("X-Device-Model", &opts.device_model)] {
        if let Some(v) = val.as_deref().filter(|s| !s.is_empty()) { check_no_crlf(v)?; out.push((hdr.to_owned(), v.to_owned())); }
    }
    for (k, v) in &opts.extra_headers {
        if k.is_empty() || k.bytes().any(|b| b <= 0x20 || b >= 0x7F || b == b':') { return Err(ProtocolError::InvalidHttp("invalid HTTP header name")); }
        check_no_crlf(v)?; out.push((k.clone(), v.clone()));
    }
    Ok(out)
}
#[inline]
fn has_uri_scheme(s: &str) -> bool {
    s.split_once(':').is_some_and(|(p, _)| !p.is_empty() && p.as_bytes()[0].is_ascii_alphabetic() && p.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')))
}
#[inline]
fn check_no_crlf(s: &str) -> Result<(), ProtocolError> {
    if s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) { Err(ProtocolError::InvalidHttp("forbidden control byte in header")) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::sub::url::parse_http_url;
    #[test]
    fn validates_headers_redirects_and_cross_origin_stripping() {
        let def = SubscriptionRequestOptions::default();
        assert_eq!(fetch_https_subscription("not-a-url", &def), Err(ProtocolError::MissingScheme));
        assert!(matches!(fetch_https_subscription("ftp://example.com/s", &def), Err(ProtocolError::UnsupportedScheme(_))));
        assert!(matches!(fetch_https_subscription("https://127.0.0.1/s", &def), Err(ProtocolError::InvalidHttp(_))));
        let cur = parse_http_url("https://panel.example/a/setup.php?x=1").unwrap();
        assert_eq!(extract_location_header("HTTP/1.1 302\r\nLocation: https://sub.connecti24.info/t\r\n"), Some("https://sub.connecti24.info/t"));
        assert_eq!((resolve_redirect_target(&cur, "/v2/sub").unwrap().as_str(), resolve_redirect_target(&cur, "v2/feed?k=2").unwrap().as_str(), resolve_redirect_target(&cur, "?tok=9").unwrap().as_str()),
            ("https://panel.example/v2/sub", "https://panel.example/a/v2/feed?k=2", "https://panel.example/a/setup.php?tok=9"));
        for bad in ["https://127.0.0.1/s", "https://169.254.169.254/latest", "http://sub.connecti24.info/t", "https://localhost/x"] { assert!(resolve_redirect_target(&cur, bad).is_err()); }
        let mut h = vec![("Accept".into(), "*/*".into()), ("X-HWID".into(), "d1".into()), ("X-Device-OS".into(), "Win".into()),
            ("X-HPW-Token".into(), "t".into()), ("Cookie".into(), "s=1".into()), ("Proxy-Authorization".into(), "Basic x".into()), ("Authorization".into(), "Bearer k".into())];
        strip_sensitive_headers(&mut h); assert_eq!(h, vec![("Accept".into(), "*/*".into())]);
    }
}
