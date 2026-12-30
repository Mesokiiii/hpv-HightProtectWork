//! Unit tests for `ssrf_guard` IPv4/IPv6 ranges, host literals, ports, and resolver checks.

use super::*;

#[test]
fn guards_block_private_and_reserved_ips() {
    for bad in [
        "0.0.0.1", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
        "172.16.0.1", "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1",
        "198.18.0.1", "198.19.255.1", "198.51.100.7", "203.0.113.9",
        "224.0.0.1", "240.0.0.1", "::", "::1", "fc00::1", "fe80::1", "ff02::1",
        "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0:1.1.1.1",
        "64:ff9b::1.1.1.1", "64:ff9b:1::1", "2002:7f00:1::1", "2001::1",
        "2001:2::1", "2001:10::1", "2001:20::1", "3fff::1", "5f00::1",
        "100::1", "2001:db8::1", "1000::1",
    ] {
        assert!(!is_public_ip(bad.parse().unwrap()), "expected block for {bad}");
    }
    assert!(is_public_ip("1.1.1.1".parse().unwrap()));
    assert!(is_public_ip("2606:4700::1111".parse().unwrap()));
    assert!(is_public_ip("::ffff:1.1.1.1".parse().unwrap()));
    assert!(is_public_ip("3fff:1000::1".parse().unwrap()));
}

#[test]
fn guards_block_internal_hosts_dots_plus_ports_and_dns_ip_literals() {
    for h in [
        "localhost", "a.localhost", "printer.local", "db.internal",
        "metadata", "redis", "example.com..", "2130706433", "0x7f000001",
        "bad_host.example", "evil$host.com", "[example.com]",
    ] {
        assert!(!is_public_host_literal(h), "expected host block for {h}");
    }
    assert_eq!(
        validate_public_https_url("HTTPS://sub.connecti24.info/tok").unwrap(),
        "https://sub.connecti24.info/tok"
    );
    assert!(validate_public_https_url("https://u@sub.example/tok").is_err());
    assert!(validate_public_https_url("https://sub.example:+443/tok").is_err());
    assert!(validate_public_https_url("https://[2606:4700::1111]:+443/tok").is_err());
    assert!(validate_public_https_url("https://metadata/computeMetadata/v1/").is_err());
    assert!(validate_public_https_url("https://sub.example../tok").is_err());
    assert_eq!(extract_url_origin("https://Sub.Example:443/x").as_deref(), Some("sub.example:443"));
    assert!(extract_url_origin("https://sub.example:+443/x").is_none());
    assert!(resolve_and_check_public_ip("127.0.0.1", 443).is_err());
    assert!(resolve_and_check_public_ip("169.254.169.254", 80).is_err());
    assert_eq!(
        resolve_and_check_public_ip("1.1.1.1", 443).unwrap(),
        vec!["1.1.1.1:443".parse().unwrap()]
    );
}
