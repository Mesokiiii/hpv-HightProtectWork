//! Cross-platform unit tests for Linux `nftables`, `systemd`, `sd_notify`, and proxy guard.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{
    render_hpwd_unit, render_nft_apply_script, render_nft_rollback_script, render_pq_server_unit,
    NftKillSwitch, NftKillSwitchConfig, SystemdUnitConfig,
};
use crate::os::net::OsNetError;

fn sample_nft_cfg() -> NftKillSwitchConfig {
    NftKillSwitchConfig {
        tun_ifname: "hpw0".into(),
        server_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        server_port: 443,
        server_proto_udp: true,
        allow_lan: true,
        allow_dhcp: true,
        allow_dns_on_tun: true,
    }
}

#[test]
fn nft_apply_rollback_and_dry_run_guard() {
    let cfg = sample_nft_cfg();
    let script = render_nft_apply_script(&cfg).expect("valid IPv4 config");
    assert!(script.starts_with("table inet new_hpw_ks\ndelete table inet new_hpw_ks\n"));
    for needle in [
        "type filter hook output priority 0; policy drop;", "oifname \"lo\" accept",
        "oifname != \"hpw0\" udp dport 53 counter drop", "oifname != \"hpw0\" tcp dport 853 counter drop",
        "oifname \"hpw0\" ct state established,related accept",
        "ip daddr 198.51.100.9 udp dport 443 ct state established,related accept",
        "ip daddr 198.51.100.9 udp dport 443 accept", "oifname \"hpw0\" udp dport 53 accept",
        "oifname \"hpw0\" tcp dport 853 accept", "oifname \"hpw0\" accept", "192.168.0.0/16", "fc00::/7",
        "ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
        "ip6 daddr { ff02::1:2, fe80::/10 } udp sport 546 udp dport 547 accept",
        "ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept",
    ] {
        assert!(script.contains(needle), "missing nft rule: {needle}");
    }
    let dns_pos = script.find("oifname != \"hpw0\" udp dport 53 counter drop").unwrap();
    let est_pos = script.find("ct state established,related accept").unwrap();
    let lan_pos = script.find("192.168.0.0/16").unwrap();
    assert!(dns_pos < est_pos && dns_pos < lan_pos);
    assert_eq!(render_nft_rollback_script(), "table inet new_hpw_ks\ndelete table inet new_hpw_ks\n");

    let mut no_dns_lan = cfg.clone();
    no_dns_lan.allow_dns_on_tun = false;
    let s_ndl = render_nft_apply_script(&no_dns_lan).expect("valid config");
    assert!(s_ndl.contains("oifname != \"hpw0\" udp dport 53 counter drop") && !s_ndl.contains("oifname \"hpw0\" udp dport 53 accept"));

    let v6 = NftKillSwitchConfig {
        tun_ifname: "tun_v6-1".into(), server_port: 8443, server_proto_udp: false,
        server_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
        allow_lan: false, allow_dhcp: false, allow_dns_on_tun: false,
    };
    let s6 = render_nft_apply_script(&v6).expect("valid IPv6 config");
    assert!(s6.contains("ip6 daddr 2001:db8::7 tcp dport 8443 accept"));
    assert!(s6.contains("oifname != \"tun_v6-1\" tcp dport 853 counter drop"));
    assert!(!s6.contains("192.168.0.0/16") && !s6.contains("udp sport 68"));

    let mut guard = NftKillSwitch::activate(&cfg, true).expect("dry-run activate");
    assert!(guard.is_armed() && guard.is_dry_run() && guard.rendered_script() == script);
    guard.disarm().expect("disarm");
    assert!(!guard.is_armed());
}

#[test]
fn nft_rejects_injection_and_invalid_endpoints() {
    let base = sample_nft_cfg();
    for bad_if in ["", "this_ifname_is_too_long", "hpw0\"; accept; #", "hpw0\naccept", "hpw 0"] {
        let mut c = base.clone();
        c.tun_ifname = bad_if.into();
        assert!(matches!(render_nft_apply_script(&c), Err(OsNetError::InvalidInput(_))));
    }
    let mut bad_port = base.clone();
    bad_port.server_port = 0;
    assert!(matches!(render_nft_apply_script(&bad_port), Err(OsNetError::InvalidInput(_))));
    for ip in [IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V6(Ipv6Addr::UNSPECIFIED), IpAddr::V6("::ffff:1.2.3.4".parse().unwrap())] {
        let mut c = base.clone();
        c.server_ip = ip;
        assert!(matches!(render_nft_apply_script(&c), Err(OsNetError::InvalidInput(_))));
    }
}

#[test]
fn systemd_units_enforce_hardening_and_reject_injection() {
    let cfg = SystemdUnitConfig {
        exec_path: "/usr/local/bin/hpwd".into(),
        data_dir: "/var/lib/new_hpw".into(),
        session_id: "default".into(),
        user: Some("hpwd".into()),
        listen_addr: Some("0.0.0.0:443".into()),
        psk_env_file: Some("/etc/new_hpw/psk.env".into()),
    };
    let hpwd = render_hpwd_unit(&cfg).expect("hpwd unit");
    for req in [
        "Type=notify", "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
        "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE", "NoNewPrivileges=yes", "ProtectSystem=strict",
        "ProtectHome=yes", "PrivateTmp=yes", "MemoryDenyWriteExecute=yes",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX", "RestrictNamespaces=yes",
        "LockPersonality=yes", "WatchdogSec=30s", "Restart=on-failure", "MemoryMax=128M",
        "User=hpwd", "EnvironmentFile=/etc/new_hpw/psk.env",
    ] {
        assert!(hpwd.contains(req), "missing directive: {req}");
    }

    let srv_cfg = SystemdUnitConfig {
        exec_path: "/usr/local/bin/new_hpw".into(), data_dir: String::new(), session_id: String::new(),
        user: None, listen_addr: Some("[::]:443".into()), psk_env_file: None,
    };
    let srv = render_pq_server_unit(&srv_cfg).expect("server unit");
    assert!(srv.contains("ExecStart=/usr/local/bin/new_hpw --serve [::]:443"));
    assert!(srv.contains("DynamicUser=yes") && srv.contains("MemoryMax=256M"));
    assert!(srv.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE") && !srv.contains("CAP_NET_ADMIN"));
    assert!(srv.contains("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX"));

    let mut bad = cfg.clone();
    bad.exec_path = "/usr/bin/hpwd\nExecStartPost=/bin/sh".into();
    assert!(matches!(render_hpwd_unit(&bad), Err(OsNetError::InvalidInput(_))));
    let mut bad_dash = cfg.clone();
    bad_dash.session_id = "-evil".into();
    assert!(matches!(render_hpwd_unit(&bad_dash), Err(OsNetError::InvalidInput(_))));
    let mut bad_nul = cfg;
    bad_nul.session_id = "ok\0evil".into();
    assert!(matches!(render_hpwd_unit(&bad_nul), Err(OsNetError::InvalidInput(_))));
}
