//! Pure offline unit tests for `os::net::tun_os` (zero live OS route mutations).

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{
    add_bypass_routes, extract_profile_hosts, has_wintun_dll, is_process_elevated, is_public_ipv4,
    is_public_ipv6, resolve_interface_alias, resolve_profile_ips, resolve_profile_ipv4s,
    DEFAULT_TUN_DNS, DEFAULT_TUN_GW, DEFAULT_TUN_IPV4, DEFAULT_TUN_MASK, DEFAULT_TUN_METRIC,
    DEFAULT_TUN_NAME,
};
use crate::protocol::{ProxyKind, ServerProfile};

#[test]
fn defaults_are_well_formed() {
    assert_eq!(DEFAULT_TUN_NAME, "hpw-tun0");
    assert_eq!(DEFAULT_TUN_IPV4, "10.255.0.1");
    assert_eq!(DEFAULT_TUN_MASK, "255.255.255.252");
    assert_eq!(DEFAULT_TUN_GW, "10.255.0.2");
    assert_eq!(DEFAULT_TUN_DNS, &["1.1.1.1", "8.8.8.8"]);
    assert_eq!(DEFAULT_TUN_METRIC, 3);
}

#[test]
fn extract_hosts_vless_hysteria_and_case_insensitive_json() {
    let profile = ServerProfile::new(ProxyKind::Vless, "edge01.example.net".into(), 443);
    assert_eq!(extract_profile_hosts(&profile), vec!["edge01.example.net"]);

    let mut ci = ServerProfile::new(ProxyKind::XrayJson, "xray-json".into(), 0);
    ci.push_extra("xray_json", r#"{"Outbounds":[
        {"Protocol":"VLESS","Settings":{"Vnext":[{"Address":"ci-node.example.org","port":443}]}},
        {"protocol":"hysteria","settings":{"address":"hy2.example.org","port":8443}},
        {"protocol":"freedom","settings":{"address":"ignored.direct.local"}},
        {"protocol":"blackhole","settings":{"address":"ignored.block.local"}},
        {"protocol":"dns","settings":{"address":"9.9.9.9"}}
    ]}"#);
    assert_eq!(extract_profile_hosts(&ci), vec!["ci-node.example.org", "hy2.example.org"]);
}

#[test]
fn extract_hosts_multi_outbound_balancer_dedup() {
    let mut profile = ServerProfile::new(ProxyKind::XrayJson, "multi-outbound".into(), 0);
    profile.push_extra("xray_json", r#"{"outbounds":[
        {"protocol":"vless","settings":{"vnext":[
            {"address":"Node-A.example.com","port":443},
            {"address":"node-a.example.com","port":8443},
            {"address":"0.0.0.0","port":443}
        ]}},
        {"protocol":"trojan","settings":{"servers":[{"address":"198.51.100.10","port":443}]}},
        {"protocol":"wireguard","settings":{"peers":[
            {"endpoint":"203.0.113.7:51820"},
            {"endpoint":"[2001:db8::9]:51820"}
        ]}},
        {"protocol":"loopback","settings":{"address":"127.0.0.1"}}
    ]}"#);
    assert_eq!(
        extract_profile_hosts(&profile),
        vec!["Node-A.example.com", "198.51.100.10", "203.0.113.7", "2001:db8::9"]
    );
    let mut bad = ServerProfile::new(ProxyKind::XrayJson, "::1".into(), 0);
    bad.push_extra("xray_json", r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"::"},{"address":"127.0.0.1"},{"address":"[2001:db8::1"}]}}]}"#);
    assert!(extract_profile_hosts(&bad).is_empty());
}

#[test]
fn public_ip_filters_cgnat_reserved_and_ipv6_specials() {
    for blocked in [
        Ipv4Addr::new(0, 1, 2, 3), Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(100, 127, 255, 254), Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(169, 254, 1, 2),
        Ipv4Addr::new(172, 16, 5, 4), Ipv4Addr::new(192, 0, 0, 1), Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 19, 255, 1), Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(240, 0, 0, 1), Ipv4Addr::new(255, 255, 255, 255),
    ] {
        assert!(!is_public_ipv4(blocked), "must reject {blocked}");
    }
    for ok in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(100, 63, 255, 1), Ipv4Addr::new(198, 51, 100, 10)] {
        assert!(is_public_ipv4(ok), "must allow {ok}");
    }
    for bad6 in ["::1", "fc00::1", "fe80::1", "ff02::fb", "64:ff9b::1.2.3.4", "64:ff9b:1::1", "100::1", "2001::1", "2001:10::1", "2001:20::1", "2002:c000:0201::1"] {
        assert!(!is_public_ipv6(bad6.parse().unwrap()), "must reject {bad6}");
    }
    assert!(is_public_ipv6("2606:4700:4700::1111".parse().unwrap()));
}

#[test]
fn resolve_profile_ips_returns_both_v4_and_v6_public_only() {
    let mut profile = ServerProfile::new(ProxyKind::XrayJson, "0.0.0.0".into(), 0);
    profile.push_extra("xray_json", r#"{"outbounds":[
        {"protocol":"vless","settings":{"vnext":[
            {"address":"1.1.1.1"},{"address":"1.1.1.1"},{"address":"100.64.0.9"},
            {"address":"192.0.0.8"},{"address":"198.18.1.1"},{"address":"240.0.0.5"}
        ]}},
        {"protocol":"wireguard","settings":{"peers":[
            {"endpoint":"8.8.4.4:51820"},
            {"endpoint":"[2606:4700:4700::1111]:51820"},
            {"endpoint":"[fd20::1]:51820"}
        ]}}
    ]}"#);
    assert_eq!(resolve_profile_ipv4s(&profile), vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 4, 4)]);
    assert_eq!(
        resolve_profile_ips(&profile),
        vec![
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
            IpAddr::V6("2606:4700:4700::1111".parse().unwrap()),
        ]
    );
}

#[test]
fn bypass_rejects_zero_gw_and_zero_if_alias_is_none() {
    assert!(add_bypass_routes(&[Ipv4Addr::new(1, 1, 1, 1)], [0, 0, 0, 0], 1).is_err());
    assert!(super::wait_for_tun_interface_luid("../evil", std::time::Duration::from_millis(1)).is_err());
    assert_eq!(resolve_interface_alias(0), None);
}

#[test]
fn privilege_and_wintun_detection_smoke() {
    let _elevated: bool = is_process_elevated();
    let uniq = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("hpw_tun_os_test_{uniq}_{}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp test dir");
    let fake_xray = dir.join("xray.exe");

    #[cfg(windows)] {
        assert!(!has_wintun_dll(&fake_xray));
        fs::write(dir.join("wintun.dll"), b"stub").expect("write stub wintun.dll");
        assert!(has_wintun_dll(&fake_xray));
    }
    #[cfg(not(windows))] { let _ = has_wintun_dll(&fake_xray); }
    let _ = fs::remove_dir_all(&dir);
}
