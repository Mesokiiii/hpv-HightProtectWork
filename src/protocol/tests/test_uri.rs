//! Unit tests for Base64/Base64URL, percent-coding, `QueryIter`, `parse_host_port`, and zeroize.

use crate::lowlevel::Zeroize;
use crate::protocol::uri::{
    decode_base64_flexible, encode_base64, encode_base64_url_nopad, parse_host_port,
    percent_decode, percent_encode, query_iter, ProxyKind, ServerProfile,
};
use crate::protocol::ProtocolError;

#[test]
fn base64_flexible_standard_url_unpadded_and_whitespace() {
    let payload = b"hello\xfb\xffworld?!";
    let std_b64 = encode_base64(payload);
    let url_b64 = encode_base64_url_nopad(payload);

    assert_eq!(decode_base64_flexible(&std_b64).unwrap(), payload);
    assert_eq!(decode_base64_flexible(&url_b64).unwrap(), payload);

    let unpadded = std_b64.trim_end_matches('=');
    assert_eq!(decode_base64_flexible(unpadded).unwrap(), payload);

    let with_ws = format!("  {}\r\n\t{}  ", &std_b64[..8], &std_b64[8..]);
    assert_eq!(decode_base64_flexible(&with_ws).unwrap(), payload);

    assert_eq!(decode_base64_flexible("A"), Err(ProtocolError::InvalidBase64));
    assert_eq!(
        decode_base64_flexible("SGVs$G8="),
        Err(ProtocolError::InvalidBase64)
    );
    assert_eq!(
        decode_base64_flexible("SGVs=G8="),
        Err(ProtocolError::InvalidBase64)
    );
}

#[test]
fn percent_decode_preserves_plus_and_handles_utf8() {
    assert_eq!(percent_decode("plain+key=abc"), "plain+key=abc");
    assert_eq!(
        percent_decode("%F0%9F%87%A9%F0%9F%87%AA%20Berlin%20%231"),
        "🇩🇪 Berlin #1"
    );
    assert_eq!(percent_decode("bad%ZZ%2"), "bad%ZZ%2");
    assert_eq!(percent_encode("a b+c/d"), "a%20b%2Bc%2Fd");
}

#[test]
fn query_iter_zero_alloc_splits_cleanly() {
    let pairs: Vec<(&str, &str)> = query_iter("?security=reality&&sni=example.com&flag&path=/a=b")
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("security", "reality"),
            ("sni", "example.com"),
            ("flag", ""),
            ("path", "/a=b"),
        ]
    );
    assert_eq!(query_iter("").next(), None);
}

#[test]
fn parse_host_port_supports_ipv6_ipv4_domain_and_rejects_bad() {
    assert_eq!(
        parse_host_port("[::1]:443").unwrap(),
        ("::1".to_owned(), 443)
    );
    assert_eq!(
        parse_host_port("[2001:db8::abcd]:8443").unwrap(),
        ("2001:db8::abcd".to_owned(), 8443)
    );
    assert_eq!(
        parse_host_port("edge.example.com:443").unwrap(),
        ("edge.example.com".to_owned(), 443)
    );
    assert!(parse_host_port("::1:443").is_err());
    assert!(parse_host_port("[::1]:0").is_err());
    assert!(parse_host_port("example.com").is_err());
    assert!(parse_host_port("[::1]extra:443").is_err());
}

#[test]
fn server_profile_id_and_zeroize_secrets() {
    let mut p = ServerProfile::new(ProxyKind::Vless, "1.2.3.4".into(), 443);
    p.uuid_or_user = "secret-uuid".into();
    p.secret = "top-secret".into();
    p.pbk = "pubkey-material".into();
    p.push_extra("flow", "xtls-rprx-vision");
    p.finalize_id();

    assert_eq!(p.id.len(), 16);
    assert_eq!(p.get_extra("FLOW"), Some("xtls-rprx-vision"));

    p.zeroize();
    assert!(p.secret.is_empty());
    assert!(p.uuid_or_user.is_empty());
    assert!(p.pbk.is_empty());
    assert!(p.extra_params.iter().all(|(_, v)| v.is_empty()));
}
