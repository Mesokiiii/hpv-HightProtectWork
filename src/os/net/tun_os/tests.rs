//! Pure offline unit tests for `os::net::tun_os` (zero live OS route mutations).

use std::fs;
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{
    extract_profile_hosts, has_wintun_dll, is_process_elevated, resolve_profile_ipv4s,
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
fn extract_hosts_vless_profile() {
    let profile = ServerProfile::new(ProxyKind::Vless, "edge01.example.net".into(), 443);
    assert_eq!(extract_profile_hosts(&profile), vec!["edge01.example.net"]);
}

#[test]
fn extract_hosts_hysteria2_xray_json() {
    let mut profile = ServerProfile::new(ProxyKind::XrayJson, "xray-json".into(), 0);
    profile.push_extra("xray_json", r#"{"outbounds":[
        {"protocol":"hysteria","settings":{"address":"hy2.example.org","port":8443}},
        {"protocol":"freedom","settings":{"address":"ignored.direct.local"}},
        {"protocol":"blackhole","settings":{"address":"ignored.block.local"}},
        {"protocol":"dns","settings":{"address":"9.9.9.9"}}
    ]}"#);
    assert_eq!(extract_profile_hosts(&profile), vec!["hy2.example.org"]);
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
}

#[test]
fn resolve_profile_ipv4s_filters_non_public_and_dedups() {
    let mut profile = ServerProfile::new(ProxyKind::XrayJson, "0.0.0.0".into(), 0);
    profile.push_extra("xray_json", r#"{"outbounds":[
        {"protocol":"vless","settings":{"vnext":[
            {"address":"1.1.1.1"},{"address":"1.1.1.1"},{"address":"127.0.0.1"},
            {"address":"10.0.0.1"},{"address":"172.16.5.4"},{"address":"192.168.1.1"},
            {"address":"169.254.1.2"},{"address":"224.0.0.1"},{"address":"255.255.255.255"}
        ]}},
        {"protocol":"wireguard","settings":{"peers":[
            {"endpoint":"8.8.4.4:51820"},{"endpoint":"[2001:db8::1]:51820"}
        ]}}
    ]}"#);
    assert_eq!(
        resolve_profile_ipv4s(&profile),
        vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 4, 4)]
    );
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
    #[cfg(not(windows))] {
        let _ = has_wintun_dll(&fake_xray);
    }
    let _ = fs::remove_dir_all(&dir);
}
