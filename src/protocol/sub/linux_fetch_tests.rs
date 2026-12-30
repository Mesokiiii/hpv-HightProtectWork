//! Unit tests for `linux_fetch` curl args, proxy CONNECT skipping, and SSRF guards.

use super::*;

#[test]
fn splits_headers_skips_proxy_200_and_builds_hardened_curl_args() {
    let raw = b"HTTP/1.1 200 Connection established\r\nProxy-Agent: test\r\n\r\n\
        HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\nProfile-Title: base64:TGludXg=\r\n\r\nHTTP/kept\nvless://t";
    let (code, head, body) = split_curl_headers_and_body(raw).unwrap();
    assert_eq!((code, body, parse_raw_headers_meta(head).profile_title.as_deref()), (200, &b"HTTP/kept\nvless://t"[..], Some("Linux")));
    assert_eq!(split_curl_headers_and_body(b"HTTP/1.1 302\r\nLocation: /x\r\n\r\nHTTP/1.1 200\r\n\r\n").unwrap().0, 302);
    let args = build_curl_args();
    assert_eq!(args.first().map(String::as_str), Some("-q"));
    assert!(args.iter().any(|a| a == "--tlsv1.2") && args.windows(2).any(|w| w == ["-K", "-"]) && !args.iter().any(|a| a == "--location" || a == "--max-redirs"));
    let opts = SubscriptionRequestOptions { user_agent: "hpw/1".into(), hwid: Some("dev1".into()), ..Default::default() };
    let parsed = parse_http_url("https://sub.example.com/feed?k=1").unwrap();
    let cfg = String::from_utf8(build_curl_stdin_config("https://sub.example.com/feed?k=1", &opts.user_agent, &build_validated_headers(&parsed, &opts).unwrap())).unwrap();
    assert!(cfg.contains("url = \"https://sub.example.com/feed?k=1\"") && cfg.contains("header = \"X-HWID: dev1\""));
    assert!(matches!(fetch_linux_subscription("https://127.0.0.1/s", &opts), Err(ProtocolError::InvalidHttp(_))));
    assert!(matches!(fetch_linux_subscription("http://127.0.0.1/s", &opts), Err(ProtocolError::InvalidHttp(_))));
    let opt_in = SubscriptionRequestOptions { allow_insecure_http: true, ..opts };
    assert!(matches!(fetch_linux_subscription("http://169.254.169.254/latest", &opt_in), Err(ProtocolError::InvalidHttp(_))));
}
