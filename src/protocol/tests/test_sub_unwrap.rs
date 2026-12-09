//! Unit tests for `^Happ/` UA defaults, opt-in Remnawave/HWID headers,
//! deep-link/HTML redirector unwrapping, and extended `SubscriptionMeta` parsing.

use crate::protocol::sub::unwrap::MAX_HTML_REDIRECTOR_BYTES;
use crate::protocol::sub::winhttp_fetch::build_validated_headers;
use crate::protocol::sub::{
    build_http11_get_request, extract_html_redirector_sub_url, parse_http_url,
    unwrap_subscription_input_url, SubscriptionMeta, SubscriptionRequestOptions, DEFAULT_SUB_UA,
};
use crate::protocol::ProtocolError;

#[test]
fn default_ua_and_opt_in_device_headers_and_crlf_guards() {
    assert!(DEFAULT_SUB_UA.starts_with("Happ/") && DEFAULT_SUB_UA == "Happ/4.8.11");
    let def = SubscriptionRequestOptions::default();
    assert_eq!(def.user_agent, DEFAULT_SUB_UA);
    assert!(def.hwid.is_none() && def.device_os.is_none() && def.ver_os.is_none() && def.device_model.is_none());

    let url = parse_http_url("https://sub.node-green.ru/TOK").unwrap();
    let req_def = core::str::from_utf8(&build_http11_get_request(&url, &def).unwrap()).unwrap().to_owned();
    assert!(req_def.contains("User-Agent: Happ/4.8.11\r\n"));
    for h in ["X-HWID", "X-Device-OS", "X-Ver-OS", "X-Device-Model"] {
        assert!(!req_def.contains(h), "default request leaked {h}");
    }
    assert!(!build_validated_headers(&url, &def).unwrap().iter().any(|(k, _)| k.starts_with("X-")));

    let opt = SubscriptionRequestOptions {
        hwid: Some("hw-deadbeef".into()), device_os: Some("Windows".into()),
        ver_os: Some("11.0.26100".into()), device_model: Some("ThinkPad-X1".into()),
        ..def.clone()
    };
    let req_opt = core::str::from_utf8(&build_http11_get_request(&url, &opt).unwrap()).unwrap().to_owned();
    let hdr_opt = build_validated_headers(&url, &opt).unwrap();
    for (k, v) in [
        ("X-HWID", "hw-deadbeef"), ("X-Device-OS", "Windows"),
        ("X-Ver-OS", "11.0.26100"), ("X-Device-Model", "ThinkPad-X1"),
    ] {
        assert!(req_opt.contains(&format!("{k}: {v}\r\n")), "missing {k} in HTTP/1.1 req");
        assert!(hdr_opt.contains(&(k.into(), v.into())), "missing {k} in validated headers");
    }

    let bad_ver = SubscriptionRequestOptions { ver_os: Some("11\r\nX-Evil: 1".into()), ..def.clone() };
    assert!(matches!(build_http11_get_request(&url, &bad_ver), Err(ProtocolError::InvalidHttp(_))));
    assert!(matches!(build_validated_headers(&url, &bad_ver), Err(ProtocolError::InvalidHttp(_))));

    let bad_model = SubscriptionRequestOptions { device_model: Some("PC\nInjected: 1".into()), ..def };
    assert!(matches!(build_http11_get_request(&url, &bad_model), Err(ProtocolError::InvalidHttp(_))));
    assert!(matches!(build_validated_headers(&url, &bad_model), Err(ProtocolError::InvalidHttp(_))));
}

#[test]
fn unwraps_deep_links_and_extracts_bounded_html_redirector() {
    for (raw, expected) in [
        ("happ://add/https://sub.node-green.ru/TOK", "https://sub.node-green.ru/TOK"),
        ("happ://add/https%3A%2F%2Fsub.node-green.ru%2FTOK%3Fk%3D1", "https://sub.node-green.ru/TOK?k=1"),
        ("newhpw://add/https://nam-connect.online/tok", "https://nam-connect.online/tok"),
        ("v2raytun://import/https://v2.example.org/sub", "https://v2.example.org/sub"),
        ("https://direct.example.org/feed", "https://direct.example.org/feed"),
        ("happ://add/javascript:alert(1)", "happ://add/javascript:alert(1)"),
    ] {
        assert_eq!(unwrap_subscription_input_url(raw), expected);
    }

    let dark_green_html = concat!(
        "<!DOCTYPE html><html lang=\"ru\"><head><style>body{background:#0b1f14;color:#8ef0b1}</style></head>",
        "<body><h1>Node Green</h1><a class=\"btn\" href=\"happ://add/https://sub.node-green.ru/TOK\">Open in Happ</a></body></html>"
    );
    assert_eq!(
        extract_html_redirector_sub_url(dark_green_html.as_bytes()).as_deref(),
        Some("https://sub.node-green.ru/TOK")
    );
    for rejected in [
        &b"<html><a href=\"happ://add/http://sub.node-green.ru/TOK\">x</a></html>"[..],
        b"<html><a href=\"happ://add/javascript:alert(1)\">x</a></html>",
        b"happ://add/https://sub.node-green.ru/TOK",
    ] {
        assert_eq!(extract_html_redirector_sub_url(rejected), None);
    }

    let mut huge = b"<!doctype html><html><a href=\"happ://add/https://sub.node-green.ru/TOK\"></a>".to_vec();
    huge.resize(MAX_HTML_REDIRECTOR_BYTES + 1, b' ');
    assert_eq!(extract_html_redirector_sub_url(&huge), None);
}

#[test]
fn subscription_meta_fallback_provider_aliases_hwid_and_noise_filter() {
    let meta = SubscriptionMeta::parse_from_headers([
        ("Fallback-Url", "https://nam-connect.online/tok"),
        ("Providerid", "GngjX0Dn"),
        ("update-always", "true"),
        ("subscription-update-interval", "2"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("x-xss-protection", "1; mode=block"),
        ("x-robots-tag", "noindex"),
        ("x-powered-by", "Express"),
        ("x-clacks-overhead", "GNU Terry Pratchett"),
        ("x-dns-prefetch-control", "off"),
        ("x-download-options", "noopen"),
        ("x-permitted-cross-domain-policies", "none"),
        ("Happ-Custom", "split-v3"),
        ("X-Provider-Tier", "pro"),
    ]);
    assert_eq!(meta.fallback_url.as_deref(), Some("https://nam-connect.online/tok"));
    assert_eq!(meta.provider_id.as_deref(), Some("GngjX0Dn"));
    assert!(meta.update_always && meta.update_interval_hours == Some(2));
    assert_eq!(meta.extra_headers, vec![
        ("happ-custom".into(), "split-v3".into()),
        ("x-provider-tier".into(), "pro".into()),
    ]);

    let bad_fb = SubscriptionMeta::parse_from_headers([
        ("Fallback-Url", "http://nam-connect.online/tok"),
        ("subscription-auto-update-open-enable", "1"),
        ("update-interval", "3"),
    ]);
    assert!(bad_fb.fallback_url.is_none() && bad_fb.update_always && bad_fb.update_interval_hours == Some(3));

    let prio = SubscriptionMeta::parse_from_headers([
        ("subscription-update-interval", "2"),
        ("profile-update-interval", "6"),
        ("update-interval", "3"),
    ]);
    assert_eq!(prio.update_interval_hours, Some(6));

    for (hdr, val) in [
        ("X-Hwid-Active", "true"), ("X-Hwid-Limit", "true"),
        ("X-Hwid-Limit", "3"), ("X-Hwid-Not-Supported", "true"),
    ] {
        assert!(SubscriptionMeta::parse_from_headers([(hdr, val)]).hwid_required, "expected hwid_required for {hdr}: {val}");
    }
}
