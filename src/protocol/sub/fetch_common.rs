//! Shared redirect, header validation, and cross-origin stripping helpers for subscription fetchers.

use crate::protocol::error::ProtocolError;
use crate::protocol::sub::fetcher::{check_header_value, SubscriptionRequestOptions};
use crate::protocol::sub::headers::SubscriptionMeta;
use crate::protocol::sub::ssrf_guard::{extract_url_origin, validate_public_https_url};
use crate::protocol::sub::url::ParsedHttpUrl;

pub(super) fn extract_location_header(raw_headers: &str) -> Option<&str> {
    raw_headers.split('\n').find_map(|l| {
        l.trim().split_once(':').and_then(|(k, v)| {
            k.trim()
                .eq_ignore_ascii_case("location")
                .then(|| v.trim())
                .filter(|s| !s.is_empty())
        })
    })
}

pub(super) fn resolve_redirect_target(cur: &ParsedHttpUrl, raw_loc: &str) -> Result<String, ProtocolError> {
    let loc = raw_loc.trim();
    let cand = if loc.starts_with("//") {
        format!("https:{loc}")
    } else if loc.starts_with('/') && cur.is_https {
        format!("https://{}{loc}", cur.host_header())
    } else if !has_uri_scheme(loc) && cur.is_https {
        let cur_path = cur.path_and_query.split(['?', '#']).next().unwrap_or("/");
        if loc.starts_with('?') {
            format!("https://{}{cur_path}{loc}", cur.host_header())
        } else if loc.starts_with('#') {
            format!("https://{}{}{loc}", cur.host_header(), cur.path_and_query)
        } else {
            format!(
                "https://{}{}{loc}",
                cur.host_header(),
                cur_path.rfind('/').map_or("/", |i| &cur_path[..=i])
            )
        }
    } else {
        loc.to_owned()
    };
    validate_public_https_url(&cand)
        .map_err(|_| ProtocolError::InvalidHttp("redirect target blocked by SSRF policy"))
}

/// Strips session/auth headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `X-HPW-*`)
/// across cross-origin redirects while preserving opt-in per-subscription `X-HWID`/`X-Device-*`
/// required by redirector-backed VPN panels (e.g. `provider.pro/setup.php` -> `sub.panel.info`).
pub(super) fn strip_sensitive_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(k, _)| {
        let l = k.to_ascii_lowercase();
        !(matches!(l.as_str(), "authorization" | "proxy-authorization" | "cookie")
            || l.starts_with("x-hpw-"))
    });
}

pub(super) fn opts_for_redirect(
    orig: &str,
    next: &str,
    opts: &SubscriptionRequestOptions,
) -> SubscriptionRequestOptions {
    let mut out = opts.clone();
    if extract_url_origin(orig) != extract_url_origin(next) {
        strip_sensitive_headers(&mut out.extra_headers);
    }
    out
}

/// Extracts [`SubscriptionMeta`] from a raw CRLF-delimited HTTP response header block.
pub fn parse_raw_headers_meta(raw_headers: &str) -> SubscriptionMeta {
    let mut meta = SubscriptionMeta::default();
    for line in raw_headers
        .split('\n')
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("HTTP/"))
    {
        if let Some((k, v)) = line.split_once(':') {
            meta.apply_header(k, v);
        }
    }
    meta
}

pub(crate) fn build_validated_headers(
    parsed: &ParsedHttpUrl,
    opts: &SubscriptionRequestOptions,
) -> Result<Vec<(String, String)>, ProtocolError> {
    if parsed.host.bytes().any(|b| b <= 0x20 || b >= 0x7F)
        || parsed.path_and_query.bytes().any(|b| b <= 0x20 || b >= 0x7F)
    {
        return Err(ProtocolError::InvalidHttp("forbidden control byte in URL"));
    }
    check_header_value(&opts.user_agent)?;
    let mut out = vec![("Accept".to_owned(), "*/*".to_owned())];
    for (hdr, val) in [
        ("X-HWID", &opts.hwid),
        ("X-Device-OS", &opts.device_os),
        ("X-Ver-OS", &opts.ver_os),
        ("X-Device-Model", &opts.device_model),
    ] {
        if let Some(v) = val.as_deref().filter(|s| !s.is_empty()) {
            check_header_value(v)?;
            out.push((hdr.to_owned(), v.to_owned()));
        }
    }
    for (k, v) in &opts.extra_headers {
        if k.is_empty() || k.bytes().any(|b| b <= 0x20 || b >= 0x7F || b == b':') {
            return Err(ProtocolError::InvalidHttp("invalid HTTP header name"));
        }
        check_header_value(v)?;
        out.push((k.clone(), v.clone()));
    }
    Ok(out)
}

#[inline]
fn has_uri_scheme(s: &str) -> bool {
    s.split_once(':').is_some_and(|(p, _)| {
        !p.is_empty()
            && p.as_bytes()[0].is_ascii_alphabetic()
            && p.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    })
}
