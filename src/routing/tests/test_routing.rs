//! Unit tests for `DomainTrie`, `CidrTrieV4`, `CidrTrieV6`, `PerAppMatcher`, and `RoutingEngine`.

use crate::routing::engine::{
    is_private_v4, is_private_v6, PerAppMatcher, PerAppMode, RouteAction, RouteContext,
    RoutingEngine,
};
use crate::routing::trie::{CidrTrieV4, CidrTrieV6, DomainTrie};

use super::proto_builder::{build_geoip_entry, build_geosite_entry, push_bytes_field};

#[test]
fn test_domain_trie_exact_suffix_boundary_and_precedence() {
    let mut trie = DomainTrie::new();
    trie.insert_suffix("com", 1u8);
    trie.insert_suffix("google.com", 2u8);
    trie.insert_suffix(".cn.google.com", 3u8);
    trie.insert_exact("api.cn.google.com", 4u8);
    trie.insert_keyword("tracker", 5u8);

    assert_eq!(trie.match_domain("api.cn.google.com"), Some(&4));
    assert_eq!(trie.match_domain("API.CN.GOOGLE.COM."), Some(&4));
    assert_eq!(trie.match_domain("www.cn.google.com"), Some(&3));
    assert_eq!(trie.match_domain("mail.google.com"), Some(&2));
    assert_eq!(trie.match_domain("google.com"), Some(&2));
    assert_eq!(trie.match_domain("notgoogle.com"), Some(&1));
    assert_eq!(trie.match_domain("my-tracker-node.io"), Some(&5));
    assert_eq!(trie.match_domain("example.org"), None);

    // Label boundary strictly enforced when TLD isn't inserted.
    let mut strict = DomainTrie::new();
    strict.insert_suffix("google.com", 9u8);
    assert_eq!(strict.match_domain("notgoogle.com"), None);
    assert_eq!(strict.match_domain("sub.google.com"), Some(&9));
}

#[test]
fn test_cidr_v4_longest_prefix_match_all_insertion_orders() {
    let mut trie = CidrTrieV4::new();
    // Insert specific first, then broad, then diverging sibling, plus /0 default.
    trie.insert_octets([10, 20, 30, 40], 32, "host");
    trie.insert_octets([10, 20, 30, 99], 24, "slash24"); // host bits masked cleanly
    trie.insert_octets([10, 20, 0, 0], 16, "slash16");
    trie.insert_octets([10, 0, 0, 0], 8, "slash8");
    trie.insert_octets([10, 20, 31, 0], 24, "sibling24");
    trie.insert_octets([0, 0, 0, 0], 0, "default");

    assert_eq!(trie.match_octets([10, 20, 30, 40]), Some(&"host"));
    assert_eq!(trie.match_octets([10, 20, 30, 1]), Some(&"slash24"));
    assert_eq!(trie.match_octets([10, 20, 31, 7]), Some(&"sibling24"));
    assert_eq!(trie.match_octets([10, 20, 99, 1]), Some(&"slash16"));
    assert_eq!(trie.match_octets([10, 99, 1, 1]), Some(&"slash8"));
    assert_eq!(trie.match_octets([8, 8, 8, 8]), Some(&"default"));
}

#[test]
fn test_cidr_v6_longest_prefix_match_overlaps() {
    let mut trie = CidrTrieV6::new();
    let p32 = 0x2001_0db8_0000_0000_0000_0000_0000_0000u128;
    let p48 = 0x2001_0db8_abcd_0000_0000_0000_0000_0000u128;
    let p64 = 0x2001_0db8_abcd_0001_0000_0000_0000_0000u128;
    let host = 0x2001_0db8_abcd_0001_0000_0000_0000_0009u128;

    trie.insert(p64, 64, "64");
    trie.insert(p32, 32, "32");
    trie.insert(host, 128, "128");
    trie.insert(p48, 48, "48");

    assert_eq!(trie.longest_prefix_match(host), Some(&"128"));
    assert_eq!(trie.longest_prefix_match(p64 | 0x55), Some(&"64"));
    assert_eq!(trie.longest_prefix_match(p48 | (2u128 << 64)), Some(&"48"));
    assert_eq!(trie.longest_prefix_match(p32 | 1), Some(&"32"));
    assert_eq!(trie.longest_prefix_match(0x2606_4700_0000_0000_0000_0000_0000_1111), None);
}

#[test]
fn test_per_app_split_tunnel_modes_and_overrides() {
    let mut excl = PerAppMatcher::new(PerAppMode::ExcludeListed);
    excl.add_app(r"C:\Program Files\Steam\Steam.exe");
    excl.add_override("telemetry.exe", RouteAction::Block);
    assert_eq!(excl.decide("STEAM.EXE"), Some(RouteAction::Direct));
    assert_eq!(excl.decide("/opt/bin/telemetry.exe"), Some(RouteAction::Block));
    assert_eq!(excl.decide("chrome.exe"), None);

    let mut only = PerAppMatcher::new(PerAppMode::OnlyListed);
    only.add_app("chrome.exe");
    assert_eq!(only.decide(r"C:\Apps\Chrome.EXE"), None);
    assert_eq!(only.decide("notepad.exe"), Some(RouteAction::Direct));

    let all = PerAppMatcher::new(PerAppMode::AllProxy);
    assert_eq!(all.decide("anything.exe"), None);
}

#[test]
fn test_routing_engine_full_precedence_and_geodata() {
    let mut engine = RoutingEngine::new();
    engine.per_app_mut().set_mode(PerAppMode::ExcludeListed);
    engine.per_app_mut().add_app("steam.exe");
    engine.per_app_mut().add_override("malware.exe", RouteAction::Block);

    let mut geosite_dat = Vec::new();
    push_bytes_field(&mut geosite_dat, 1, &build_geosite_entry("ADS", &[(2, "ads.example", false)]));
    let mut geoip_dat = Vec::new();
    push_bytes_field(&mut geoip_dat, 1, &build_geoip_entry("RU", &[(&[77, 88, 0, 0], 16)], false));

    engine.load_geosite(&geosite_dat, "ads", RouteAction::Block).unwrap();
    engine.load_geoip(&geoip_dat, "RU", RouteAction::Direct).unwrap();
    engine.add_domain_exact("force-proxy.ru", RouteAction::Proxy);

    // 1. Per-App beats Domain & CIDR
    let ctx_app = RouteContext {
        domain: Some("force-proxy.ru"),
        dst_ip_v4: Some([1, 1, 1, 1]),
        dst_port: 443,
        process_name: Some(r"C:\Games\steam.exe"),
        ..RouteContext::default()
    };
    assert_eq!(engine.decide(&ctx_app), RouteAction::Direct);
    assert_eq!(engine.decide_target("1.1.1.1", 443, Some("MALWARE.EXE")), RouteAction::Block);

    // 2. Domain beats CIDR
    let ctx_dom = RouteContext {
        domain: Some("sub.ads.example"),
        dst_ip_v4: Some([77, 88, 1, 1]),
        dst_port: 443,
        process_name: Some("chrome.exe"),
        ..RouteContext::default()
    };
    assert_eq!(engine.decide(&ctx_dom), RouteAction::Block);

    // 3. CIDR beats default
    assert_eq!(engine.decide_target("77.88.55.80", 443, Some("chrome.exe")), RouteAction::Direct);

    // 4. Private LAN bypass beats default
    assert!(is_private_v4([192, 168, 1, 1]));
    assert!(is_private_v6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    assert_eq!(engine.decide_target("192.168.1.1", 80, Some("chrome.exe")), RouteAction::Direct);
    assert_eq!(engine.decide_target("fe80::1", 80, Some("chrome.exe")), RouteAction::Direct);

    // 5. Default fallback -> Proxy
    assert_eq!(engine.decide_target("1.1.1.1", 443, Some("chrome.exe")), RouteAction::Proxy);
    assert_eq!(RouteAction::from_u8(RouteAction::Block.as_u8()), Some(RouteAction::Block));
}
