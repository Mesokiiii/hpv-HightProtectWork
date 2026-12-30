//! Unit tests for URLTest `ProbeUrl`, SSRF/UTF-8 safety, status parsing, and probe config.

use new_hpw::protocol::{ProxyKind, ServerProfile};

use crate::commands::ping_probe::{build_combined_probe_config, parse_http_status, ProbeUrl};

#[test]
fn urltest_probe_url_preserves_https_and_strips_fragment() {
    let p1 = ProbeUrl::parse_strict("https://www.gstatic.com/generate_204#frag").expect("valid https");
    assert!(p1.is_https);
    assert_eq!((p1.host.as_str(), p1.port, p1.path.as_str()), ("www.gstatic.com", 443, "/generate_204"));
    let req = String::from_utf8(p1.build_http_proxy_request()).unwrap();
    assert!(req.starts_with("CONNECT www.gstatic.com:443 HTTP/1.1\r\n"));

    let p2 = ProbeUrl::parse_strict("http://cp.cloudflare.com:8080/ping#ignored").expect("valid http");
    assert!(!p2.is_https);
    assert_eq!((p2.host.as_str(), p2.port, p2.path.as_str()), ("cp.cloudflare.com", 8080, "/ping"));
    let req2 = String::from_utf8(p2.build_http_proxy_request()).unwrap();
    assert!(req2.starts_with("GET http://cp.cloudflare.com:8080/ping HTTP/1.1\r\n"));
}

#[test]
fn urltest_probe_url_rejects_bad_schemes_ssrf_and_utf8_prefix() {
    for bad in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "www.gstatic.com/generate_204",
        "https://user@www.gstatic.com/generate_204",
        "https://127.0.0.1/generate_204",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.1/",
        "http://[::1]/",
        "https://localhost/ping",
        "https://0.0.0.0/ping",
        "https://www.gstatic.com:0/ping",
        "https://evil.com/\r\nX-Inject: 1",
        "éééééééé://example.com",
    ] {
        assert!(ProbeUrl::parse_strict(bad).is_err(), "must reject {bad}");
    }
    assert_eq!(ProbeUrl::parse("éééééééé"), ProbeUrl::default());
    assert_eq!(parse_http_status(b"HTTP/1.1 204 No Content\r\n\r\n"), Some(204));
    assert_eq!(parse_http_status(b"HTTP/1.0 200 OK\r\n"), Some(200));
    assert_eq!(parse_http_status(b"HTTP/1.1 502 Bad Gateway\r\n"), Some(502));
    assert_eq!(parse_http_status(b""), None);
    assert_eq!(parse_http_status(b"GARBAGE"), None);
}

#[test]
fn combined_probe_config_prefixes_tags_and_preserves_dialer_proxy() {
    let mut vless = ServerProfile::new(ProxyKind::Vless, "de.example.net".into(), 443);
    vless.uuid_or_user = "11111111-1111-1111-1111-111111111111".into();

    let mut chained = ServerProfile::new(ProxyKind::XrayJson, "fr.example.net".into(), 443);
    chained.push_extra(
        "xray_json",
        r#"{
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "fr.example.net", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]}]},
                    "streamSettings": {"network": "tcp", "sockopt": {"dialerProxy": "frag"}}
                },
                {
                    "tag": "frag",
                    "protocol": "freedom",
                    "settings": {"fragment": {"packets": "tlshello", "length": "10-20", "interval": "5-10"}}
                },
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"}
            ]
        }"#,
    );

    let (json_str, ports) = build_combined_probe_config(&[&vless, &chained], &[40001, 40002]);
    assert_eq!(ports, vec![Some(40001), Some(40002)]);
    let cfg: serde_json::Value = serde_json::from_str(&json_str).expect("valid probe json");
    assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);
    assert_eq!(cfg["routing"]["rules"].as_array().unwrap().len(), 2);
    assert!(json_str.contains("\"p1_proxy\""));
    assert!(json_str.contains("\"p1_frag\""));
    assert!(json_str.contains("\"dialerProxy\":\"p1_frag\""));
}
