//! Targeted regression tests for GeoIP/GeoSite bounds, v4-mapped IPv6, and fail-closed rules.

use crate::routing::engine::{PerAppMatcher, PerAppMode, RouteAction, RouteContext, RoutingEngine};
use crate::routing::geodata::{
    list_geoip_codes, load_geoip_country, load_geosite_category, ProtoError,
};
use crate::routing::trie::{CidrTrieV4, CidrTrieV6, DomainTrie};

use super::proto_builder::{push_bytes_field, push_varint_field};

#[test]
fn geoip_rejects_u64_prefix_overflow_and_uses_last_code_field() {
    let mut cidr = Vec::new();
    push_bytes_field(&mut cidr, 1, &[1, 2, 3, 4]);
    push_varint_field(&mut cidr, 2, 1u64 << 32);

    let mut entry = Vec::new();
    push_bytes_field(&mut entry, 1, b"US");
    push_bytes_field(&mut entry, 1, b"RU"); // protobuf last-field-wins
    push_bytes_field(&mut entry, 2, &cidr);

    let mut geoip_dat = Vec::new();
    push_bytes_field(&mut geoip_dat, 1, &entry);

    assert_eq!(list_geoip_codes(&geoip_dat).unwrap(), vec!["RU"]);
    let (mut v4, mut v6) = (CidrTrieV4::new(), CidrTrieV6::new());
    let err = load_geoip_country(&geoip_dat, "RU", 1u8, &mut v4, &mut v6).unwrap_err();
    assert_eq!(err, ProtoError::LengthOverflow);
    assert!(v4.is_empty());

    // IPv6 prefix > 128 must also be rejected cleanly.
    let mut cidr6 = Vec::new();
    push_bytes_field(&mut cidr6, 1, &[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    push_varint_field(&mut cidr6, 2, 129);
    let mut entry6 = Vec::new();
    push_bytes_field(&mut entry6, 1, b"DE");
    push_bytes_field(&mut entry6, 2, &cidr6);
    let mut dat6 = Vec::new();
    push_bytes_field(&mut dat6, 1, &entry6);
    assert_eq!(
        load_geoip_country(&dat6, "DE", 1u8, &mut v4, &mut v6),
        Err(ProtoError::LengthOverflow)
    );
}

#[test]
fn geosite_last_field_invalid_utf8_and_domain_len_cap() {
    let mut d_bad_utf8 = Vec::new();
    push_varint_field(&mut d_bad_utf8, 1, 2);
    push_bytes_field(&mut d_bad_utf8, 2, b"good.example");
    push_bytes_field(&mut d_bad_utf8, 2, &[0xFF, 0xFE]); // invalid UTF-8 clears earlier value

    let mut entry = Vec::new();
    push_bytes_field(&mut entry, 1, b"FIRST");
    push_bytes_field(&mut entry, 1, b"LAST");
    push_bytes_field(&mut entry, 2, &d_bad_utf8);
    let mut dat = Vec::new();
    push_bytes_field(&mut dat, 1, &entry);

    let mut trie = DomainTrie::new();
    let stats = load_geosite_category(&dat, "LAST", 1u8, &mut trie).unwrap();
    assert_eq!(stats.suffix_count, 0);
    assert!(trie.is_empty());

    let mut d_long = Vec::new();
    push_varint_field(&mut d_long, 1, 2);
    push_bytes_field(&mut d_long, 2, &vec![b'a'; 254]);
    let mut e_long = Vec::new();
    push_bytes_field(&mut e_long, 1, b"LONG");
    push_bytes_field(&mut e_long, 2, &d_long);
    let mut dat_long = Vec::new();
    push_bytes_field(&mut dat_long, 1, &e_long);
    assert_eq!(
        load_geosite_category(&dat_long, "LONG", 1u8, &mut trie),
        Err(ProtoError::LengthOverflow)
    );
}

#[test]
fn v4_mapped_ipv6_matches_cidr_v4_brackets_zone_block_and_only_listed_empty() {
    let mut engine = RoutingEngine::new();
    engine.add_cidr_v4([1, 2, 3, 4], 32, RouteAction::Block);
    // Duplicate insert with weaker action must NOT overwrite RouteAction::Block.
    engine.add_cidr_v4([1, 2, 3, 4], 32, RouteAction::Direct);
    engine.add_domain_suffix("blocked.test", RouteAction::Block);
    engine.add_domain_suffix("blocked.test", RouteAction::Proxy);

    let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 1, 2, 3, 4];
    let ctx = RouteContext { dst_ip_v6: Some(mapped), dst_port: 443, ..RouteContext::default() };
    assert_eq!(engine.decide(&ctx), RouteAction::Block);
    assert_eq!(engine.decide_target("[::ffff:1.2.3.4]", 443, None), RouteAction::Block);
    assert_eq!(engine.decide_target("[fe80::1%eth0]", 443, None), RouteAction::Direct);
    assert_eq!(engine.decide_target("fe80::1%25eth0", 443, None), RouteAction::Direct);
    assert_eq!(engine.decide_target("sub.blocked.test", 443, None), RouteAction::Block);

    let mut only = PerAppMatcher::new(PerAppMode::OnlyListed);
    only.add_app("browser.exe");
    assert_eq!(only.decide(""), Some(RouteAction::Direct));
    assert_eq!(only.decide("   "), Some(RouteAction::Direct));
}
