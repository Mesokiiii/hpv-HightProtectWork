//! Unit tests for `unwrap.rs` deep-link unwrapping and HTML redirector extraction.

use super::*;

#[test]
fn unwraps_deep_links_and_blocks_private_http() {
    assert_eq!(
        unwrap_subscription_input_url("  HAPP://ADD/https://sub.example/v1?a=1 "),
        "https://sub.example/v1?a=1"
    );
    assert_eq!(
        unwrap_subscription_input_url("v2raytun://import/https%3A%2F%2Fsub.example%2Ffeed%3Fk%3D2"),
        "https://sub.example/feed?k=2"
    );
    let loopback = "hiddify://import/http%3a%2f%2f127.0.0.1:8080/sub";
    assert_eq!(unwrap_subscription_input_url(loopback), loopback);
    for bad in [
        "happ://add/http://169.254.169.254/latest/meta-data/",
        "happ://add/http://10.0.0.5/sub",
        "happ://add/https://127.0.0.1/sub",
        "happ://add/https://metadata/x",
        "happ://add/javascript:alert(1)",
    ] {
        assert_eq!(unwrap_subscription_input_url(bad), bad);
    }
    assert_eq!(
        unwrap_subscription_input_url("newhpw://add/https://mirror.example/s"),
        "https://mirror.example/s"
    );
    assert_eq!(
        unwrap_subscription_input_url("happ://add/http://pub.example.com/sub"),
        "http://pub.example.com/sub"
    );
}

#[test]
fn extracts_html_redirector_and_decodes_amp_entities() {
    let html = b"<!DOCTYPE html><html><body><script>const p='happ://add/https://';\
        location='happ://add/https://sub.example/tok?a=1&amp;b=2&#38;c=3&#x26;d=4&#X26;e=5';</script></body></html>";
    assert_eq!(
        extract_html_redirector_sub_url(html).as_deref(),
        Some("https://sub.example/tok?a=1&b=2&c=3&d=4&e=5")
    );
    assert_eq!(extract_html_redirector_sub_url(b"happ://add/https://sub.example/not-html"), None);
    let unsafe_at = b"<html><a href=\"happ://add/https://u@evil.example/sub\"></a></html>";
    assert_eq!(extract_html_redirector_sub_url(unsafe_at), None);
    let mut oversized = b"<!doctype html><html><a href=\"happ://add/https://ok.example/s\">".to_vec();
    oversized.resize(MAX_HTML_REDIRECTOR_BYTES + 1, b' ');
    assert_eq!(extract_html_redirector_sub_url(&oversized), None);
}
