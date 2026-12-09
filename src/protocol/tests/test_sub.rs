//! Unit tests for subscription headers (`SubscriptionMeta`), Base64/plain body parsing,
//! HTTP/1.1 request building (opt-in `X-HWID`), chunked decoding, and bounded stream fetch.

use std::io::{self, Cursor, Read, Write};

use crate::protocol::{
    build_http11_get_request, encode_base64, fetch_over_stream, parse_http_response,
    parse_http_url, parse_subscription_body, parse_subscription_body_stats, ProtocolError,
    ProxyKind, SubscriptionMeta, SubscriptionRequestOptions,
};

#[test]
fn subscription_meta_parses_userinfo_and_base64_title() {
    let title_b64 = format!("base64:{}", encode_base64("🚀 Quantum VPN".as_bytes()));
    let headers = [
        (
            "Subscription-Userinfo",
            "upload=1024; download=2048; total=10240.0; expire=1893456000",
        ),
        ("Profile-Title", title_b64.as_str()),
        ("Profile-Update-Interval", "12"),
        ("Support-Url", "https://t.me/new_hpw_support"),
        ("Profile-Web-Page-Url", "https://example.org/panel"),
    ];
    let meta = SubscriptionMeta::parse_from_headers(headers);
    assert_eq!(meta.upload, 1024);
    assert_eq!(meta.download, 2048);
    assert_eq!(meta.total, 10240);
    assert_eq!(meta.expire, 1893456000);
    assert_eq!(meta.used_bytes(), 3072);
    assert_eq!(meta.remaining_bytes(), 7168);
    assert_eq!(meta.profile_title.as_deref(), Some("🚀 Quantum VPN"));
    assert_eq!(meta.update_interval_hours, Some(12));
    assert_eq!(meta.support_url.as_deref(), Some("https://t.me/new_hpw_support"));
}

#[test]
fn subscription_body_autodetects_base64_and_plaintext() {
    let plain = "\u{FEFF}# Header comment\r\n\
        vless://uuid-1@a.example.com:443?security=reality&sni=x.com&pbk=pk1#Node1\r\n\
        not-a-valid-uri\r\n\
        // another comment\r\n\
        trojan://secret@b.example.com:443?sni=b.example.com#Node2\r\n";

    let (from_plain, skipped_p) = parse_subscription_body_stats(plain.as_bytes());
    assert_eq!(from_plain.len(), 2);
    assert_eq!(skipped_p, 1);
    assert_eq!(from_plain[0].kind, ProxyKind::Vless);
    assert_eq!(from_plain[1].kind, ProxyKind::Trojan);

    let b64_body = encode_base64(plain.as_bytes());
    let from_b64 = parse_subscription_body(b64_body.as_bytes());
    assert_eq!(from_b64, from_plain);
}

#[test]
fn http11_request_hwid_strictly_opt_in_and_crlf_safe() {
    let url = parse_http_url("https://sub.example.com/v1/list?tok=abc").unwrap();
    assert!(url.is_https);
    assert_eq!(url.port, 443);

    let default_opts = SubscriptionRequestOptions::default();
    let req_bytes = build_http11_get_request(&url, &default_opts).unwrap();
    let req_str = core::str::from_utf8(&req_bytes).unwrap();
    assert!(req_str.starts_with("GET /v1/list?tok=abc HTTP/1.1\r\nHost: sub.example.com\r\n"));
    assert!(!req_str.contains("X-HWID"));

    let mut opt_in = SubscriptionRequestOptions::default();
    opt_in.hwid = Some("device-1234".into());
    let req_hwid = build_http11_get_request(&url, &opt_in).unwrap();
    assert!(core::str::from_utf8(&req_hwid)
        .unwrap()
        .contains("X-HWID: device-1234\r\n"));

    opt_in.hwid = Some("bad\r\nInjected: yes".into());
    assert!(matches!(
        build_http11_get_request(&url, &opt_in),
        Err(ProtocolError::InvalidHttp(_))
    ));
}

struct MockStream {
    written: Vec<u8>,
    reply: Cursor<Vec<u8>>,
}

impl Read for MockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reply.read(buf)
    }
}

impl Write for MockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn http11_chunked_response_and_bounded_stream_fetch() {
    let uri_line = "trojan://pass123@c.example.com:443#ChunkedNode\n";
    let b64 = encode_base64(uri_line.as_bytes());
    let (p1, p2) = b64.split_at(b64.len() / 2);
    let raw_resp = format!(
        "HTTP/1.1 200 OK\r\n\
         Transfer-Encoding: chunked\r\n\
         Subscription-Userinfo: upload=10; download=20; total=100; expire=999\r\n\
         Profile-Title: My%20Sub\r\n\r\n\
         {:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        p1.len(),
        p1,
        p2.len(),
        p2
    );

    let parsed = parse_http_response(raw_resp.as_bytes()).unwrap();
    assert_eq!(parsed.status_code, 200);
    assert_eq!(parsed.meta.profile_title.as_deref(), Some("My Sub"));
    assert_eq!(parsed.meta.total, 100);
    let nodes = parse_subscription_body(&parsed.body);
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, "ChunkedNode");

    let url = parse_http_url("http://[::1]:8080/sub").unwrap();
    let mut mock = MockStream {
        written: Vec::new(),
        reply: Cursor::new(raw_resp.clone().into_bytes()),
    };
    let fetched = fetch_over_stream(&mut mock, &url, &Default::default(), 64 * 1024).unwrap();
    assert_eq!(fetched.status_code, 200);
    assert!(core::str::from_utf8(&mock.written)
        .unwrap()
        .contains("Host: [::1]:8080\r\n"));

    let mut tiny_mock = MockStream {
        written: Vec::new(),
        reply: Cursor::new(raw_resp.into_bytes()),
    };
    assert_eq!(
        fetch_over_stream(&mut tiny_mock, &url, &Default::default(), 16),
        Err(ProtocolError::ResponseTooLarge)
    );
}
