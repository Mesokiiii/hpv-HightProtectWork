//! Native Windows WinHTTP TLS 1.2/1.3 HTTPS subscription fetcher with SSRF-guarded redirects.

#[cfg(not(target_os = "linux"))]
use crate::os::win32::ffi::{constants::ERROR_MORE_DATA, winhttp::winhttp_get};
use crate::protocol::error::ProtocolError;
use crate::protocol::sub::{
    fetcher::SubscriptionRequestOptions,
    headers_meta::sanitize_theme_url,
    ssrf_guard::{extract_url_origin, is_public_host_literal, resolve_and_check_public_ip, validate_public_https_url},
    unwrap::unwrap_subscription_input_url,
};
#[cfg(not(target_os = "linux"))]
use crate::protocol::sub::{parser::parse_subscription_body, unwrap::extract_html_redirector_sub_url, url::parse_http_url};
#[cfg(not(target_os = "linux"))]
use crate::protocol::uri::zeroize_bytes;
use crate::protocol::uri::ServerProfile;

pub use super::fetch_common::parse_raw_headers_meta;
#[cfg(test)]
use super::fetch_common::{extract_location_header, resolve_redirect_target, strip_sensitive_headers};
pub(crate) use super::fetch_common::build_validated_headers;
pub(super) use super::fetch_common::opts_for_redirect;

/// Default WinHTTP timeout (10 s), max body cap (4 MiB), and max redirect hops (3).
pub const DEFAULT_TIMEOUT_MS: i32 = 10_000;
pub const DEFAULT_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_REDIRECT_HOPS: usize = 3;

/// Decoded subscription response produced by [`fetch_https_subscription`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedSubscription {
    pub meta: super::headers::SubscriptionMeta,
    pub profiles: Vec<ServerProfile>,
    pub status_code: u16,
}

#[cfg(target_os = "linux")]
pub fn fetch_https_subscription(url: &str, opts: &SubscriptionRequestOptions) -> Result<FetchedSubscription, ProtocolError> {
    super::linux_fetch::fetch_linux_subscription(url, opts)
}

/// Fetches a subscription via WinHTTP (TLS 1.2/1.3), validating redirects and resolved IPs against SSRF.
#[cfg(not(target_os = "linux"))]
pub fn fetch_https_subscription(url: &str, opts: &SubscriptionRequestOptions) -> Result<FetchedSubscription, ProtocolError> {
    let normalized = unwrap_subscription_input_url(url);
    let (fetched, next_url) = fetch_winhttp_once(&normalized, opts)?;
    if fetched.profiles.is_empty() {
        if let Some(next) = next_url.filter(|u| u != &normalized) {
            return Ok(fetch_winhttp_once(&next, &opts_for_redirect(&normalized, &next, opts))?.0);
        }
    }
    Ok(fetched)
}

/// Fetches a subscription and falls back cleanly to a validated `https://` `fallback_url` on error,
/// stripping sensitive headers when crossing origins.
pub fn fetch_https_subscription_with_fallback(
    url: &str,
    fallback_url: Option<&str>,
    opts: &SubscriptionRequestOptions,
) -> Result<FetchedSubscription, ProtocolError> {
    fetch_https_subscription(url, opts).or_else(|primary_err| {
        let primary = unwrap_subscription_input_url(url);
        match fallback_url
            .and_then(|u| sanitize_theme_url(&unwrap_subscription_input_url(u)))
            .filter(|u| u != &primary)
        {
            Some(fb) => fetch_https_subscription(&fb, &opts_for_redirect(&primary, &fb, opts)),
            None => Err(primary_err),
        }
    })
}

#[cfg(not(target_os = "linux"))]
fn fetch_winhttp_once(url: &str, opts: &SubscriptionRequestOptions) -> Result<(FetchedSubscription, Option<String>), ProtocolError> {
    let mut parsed = parse_http_url(url)?;
    if !parsed.is_https && !opts.allow_insecure_http {
        return Err(ProtocolError::InvalidHttp("plain http:// URL blocked by policy"));
    }
    if parsed.is_https {
        validate_public_https_url(url).map_err(|_| ProtocolError::InvalidHttp("URL blocked by SSRF policy"))?;
    } else if !is_public_host_literal(&parsed.host) {
        return Err(ProtocolError::InvalidHttp("URL blocked by SSRF policy"));
    }
    let (orig_origin, mut headers) = (extract_url_origin(url), build_validated_headers(&parsed, opts)?);
    for hop in 0..=MAX_REDIRECT_HOPS {
        let _addrs = resolve_and_check_public_ip(&parsed.host, parsed.port)?;
        let mut resp = winhttp_get(
            &parsed.host, parsed.port, &parsed.path_and_query, parsed.is_https,
            &opts.user_agent, &headers, DEFAULT_TIMEOUT_MS, DEFAULT_MAX_BODY_BYTES,
        )
        .map_err(|e| {
            if e.code() == ERROR_MORE_DATA {
                ProtocolError::ResponseTooLarge
            } else {
                ProtocolError::Io(format!("winhttp request failed: {e}"))
            }
        })?;
        if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
            zeroize_bytes(&mut resp.body);
            if hop == MAX_REDIRECT_HOPS {
                return Err(ProtocolError::Io("too many HTTP redirects".into()));
            }
            let loc = super::fetch_common::extract_location_header(&resp.raw_headers)
                .ok_or_else(|| ProtocolError::Io(format!("HTTP {} missing Location", resp.status_code)))?;
            let next = super::fetch_common::resolve_redirect_target(&parsed, loc)?;
            if extract_url_origin(&next) != orig_origin {
                super::fetch_common::strip_sensitive_headers(&mut headers);
            }
            parsed = parse_http_url(&next)?;
            continue;
        }
        if !(200..300).contains(&resp.status_code) {
            zeroize_bytes(&mut resp.body);
            return Err(ProtocolError::Io(format!("HTTP status {}", resp.status_code)));
        }
        let (meta, profiles) = (parse_raw_headers_meta(&resp.raw_headers), parse_subscription_body(&resp.body));
        let next = if profiles.is_empty() { extract_html_redirector_sub_url(&resp.body) } else { None };
        zeroize_bytes(&mut resp.body);
        return Ok((FetchedSubscription { meta, profiles, status_code: resp.status_code }, next));
    }
    Err(ProtocolError::Io("too many HTTP redirects".into()))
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
        assert!(matches!(fetch_https_subscription("http://127.0.0.1/s", &def), Err(ProtocolError::InvalidHttp(_))));
        assert!(matches!(fetch_https_subscription("http://pub.example.com/s", &def), Err(ProtocolError::InvalidHttp(_))));
        let opt_in = SubscriptionRequestOptions { allow_insecure_http: true, ..def.clone() };
        assert!(matches!(fetch_https_subscription("http://169.254.169.254/latest", &opt_in), Err(ProtocolError::InvalidHttp(_))));
        let cur = parse_http_url("https://panel.example/a/setup.php?x=1").unwrap();
        assert_eq!(extract_location_header("HTTP/1.1 302\r\nLocation: https://sub.connecti24.info/t\r\n"), Some("https://sub.connecti24.info/t"));
        assert_eq!(resolve_redirect_target(&cur, "/v2/sub").unwrap(), "https://panel.example/v2/sub");
        for bad in ["https://127.0.0.1/s", "https://169.254.169.254/latest", "http://sub.connecti24.info/t", "https://localhost/x"] { assert!(resolve_redirect_target(&cur, bad).is_err()); }
        let mut h = vec![("Accept".into(), "*/*".into()), ("X-HWID".into(), "d1".into()), ("X-Device-OS".into(), "Windows".into()), ("X-HPW-Token".into(), "t".into()), ("Authorization".into(), "Bearer x".into()), ("Cookie".into(), "s=1".into())];
        strip_sensitive_headers(&mut h);
        assert_eq!(h, vec![("Accept".into(), "*/*".into()), ("X-HWID".into(), "d1".into()), ("X-Device-OS".into(), "Windows".into())]);
        let r = opts_for_redirect("https://comfyvpn.pro/setup.php", "https://sub.connecti24.info/t", &SubscriptionRequestOptions { hwid: Some("d1".into()), extra_headers: vec![("Cookie".into(), "a=1".into())], ..def });
        assert_eq!((r.hwid.as_deref(), r.extra_headers.len()), (Some("d1"), 0));
    }
}
