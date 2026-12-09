//! Unit tests for Protobuf varint, `ProtoIter`, `geoip.dat`, and `geosite.dat`.

use crate::routing::geodata::{
    encode_varint, list_geoip_codes, list_geosite_codes, load_geoip_country, load_geosite_category,
    read_tag, read_varint, split_tag, GeoIpStats, GeoSiteStats, ProtoError, ProtoIter, ProtoVal,
    WireType,
};
use crate::routing::trie::{CidrTrieV4, CidrTrieV6, DomainTrie};

use super::proto_builder::{
    build_geoip_entry, build_geosite_entry, push_bytes_field, push_tag, push_varint_field,
};

#[test]
fn test_varint_roundtrip_and_errors() {
    let cases = [0u64, 1, 127, 128, 300, 16_383, 16_384, u32::MAX as u64, u64::MAX];
    for val in cases {
        let mut buf = [0u8; 10];
        let n = encode_varint(val, &mut buf);
        assert_eq!(read_varint(&buf[..n]), Some((val, n)));
    }
    assert_eq!(read_varint(&[]), None);
    assert_eq!(read_varint(&[0x80]), None);
    assert_eq!(read_varint(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02]), None);
    assert_eq!(split_tag(0), None);
    assert_eq!(split_tag((1 << 3) | 3), None);
    assert_eq!(split_tag((5 << 3) | 2), Some((5, WireType::LengthDelimited)));
    let mut tag_buf = Vec::new();
    push_tag(&mut tag_buf, 12, 0);
    assert_eq!(read_tag(&tag_buf), Some((12, WireType::Varint, 1)));
}

#[test]
fn test_proto_iter_wire_types_and_errors() {
    let mut msg = Vec::new();
    push_varint_field(&mut msg, 1, 42);
    push_bytes_field(&mut msg, 2, b"hello");
    push_tag(&mut msg, 3, 5);
    msg.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    push_tag(&mut msg, 4, 1);
    msg.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());

    let fields: Vec<_> = ProtoIter::new(&msg).collect::<Result<_, _>>().unwrap();
    assert_eq!(fields.len(), 4);
    assert_eq!(fields[0], (1, ProtoVal::Varint(42)));
    assert_eq!(fields[1], (2, ProtoVal::Bytes(b"hello")));
    assert_eq!(fields[1].1.as_str(), Some("hello"));
    assert_eq!(fields[2], (3, ProtoVal::Fixed32(0x1234_5678)));
    assert_eq!(fields[3], (4, ProtoVal::Fixed64(0x0102_0304_0506_0708)));

    // Truncated length-delimited payload produces `ProtoError::Truncated`.
    let bad_trunc = [0x0A, 0x05, b'a', b'b'];
    assert_eq!(ProtoIter::new(&bad_trunc).next(), Some(Err(ProtoError::Truncated)));

    // Unsupported wire type 3 (deprecated start-group).
    let bad_wt = [(1u8 << 3) | 3];
    assert_eq!(ProtoIter::new(&bad_wt).next(), Some(Err(ProtoError::UnsupportedWireType(3))));
}

#[test]
fn test_geoip_dat_v4_v6_and_out_of_order_fields() {
    let v6_ru: [u8; 16] = [0x2a, 0x02, 0x06, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let us_entry = build_geoip_entry("US", &[(&[8, 8, 8, 0], 24)], false);
    // Deliberately put `country_code` AFTER `cidr` to test order-independent parsing.
    let ru_entry = build_geoip_entry("RU", &[(&[77, 88, 0, 0], 16), (&v6_ru, 32)], true);
    let priv_entry = build_geoip_entry("PRIVATE", &[(&[10, 0, 0, 0], 8)], false);

    let mut geoip_dat = Vec::new();
    push_bytes_field(&mut geoip_dat, 1, &us_entry);
    push_bytes_field(&mut geoip_dat, 1, &ru_entry);
    push_bytes_field(&mut geoip_dat, 1, &priv_entry);

    let codes = list_geoip_codes(&geoip_dat).unwrap();
    assert_eq!(codes, vec!["US", "RU", "PRIVATE"]);

    let mut v4 = CidrTrieV4::new();
    let mut v6 = CidrTrieV6::new();
    let stats = load_geoip_country(&geoip_dat, "ru", 1u8, &mut v4, &mut v6).unwrap();
    assert_eq!(stats, GeoIpStats { ipv4_count: 1, ipv6_count: 1 });
    assert_eq!(v4.match_octets([77, 88, 55, 1]), Some(&1));
    assert_eq!(v4.match_octets([8, 8, 8, 8]), None);
    let mut query_v6 = v6_ru;
    query_v6[15] = 0x42;
    assert_eq!(v6.match_octets(query_v6), Some(&1));
}

#[test]
fn test_geosite_dat_all_domain_types() {
    let ads = build_geosite_entry(
        "CATEGORY-ADS-ALL",
        &[
            (2, "doubleclick.net", false),
            (3, "exact-ad.example.com", false),
            (0, "telemetry-kw", true), // proto3 default Plain (type=0 omitted!)
            (1, r"^ad[0-9]+\.foo\.com$", false),
        ],
    );
    let google = build_geosite_entry("GOOGLE", &[(2, "google.com", false)]);

    let mut geosite_dat = Vec::new();
    push_bytes_field(&mut geosite_dat, 1, &ads);
    push_bytes_field(&mut geosite_dat, 1, &google);

    assert_eq!(list_geosite_codes(&geosite_dat).unwrap(), vec!["CATEGORY-ADS-ALL", "GOOGLE"]);

    let mut trie = DomainTrie::new();
    let stats = load_geosite_category(&geosite_dat, "category-ads-all", "block", &mut trie)
        .unwrap();
    assert_eq!(
        stats,
        GeoSiteStats { suffix_count: 1, exact_count: 1, keyword_count: 1, regex_skipped: 1 }
    );
    assert_eq!(trie.match_domain("stats.doubleclick.net"), Some(&"block"));
    assert_eq!(trie.match_domain("exact-ad.example.com"), Some(&"block"));
    assert_eq!(trie.match_domain("sub.exact-ad.example.com"), None);
    assert_eq!(trie.match_domain("foo-TELEMETRY-KW.bar.org"), Some(&"block"));
    assert_eq!(trie.match_domain("www.google.com"), None);
}
