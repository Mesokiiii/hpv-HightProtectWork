//! Cross-platform unit tests for Linux `nftables`, `systemd`, `sd_notify`, and proxy guard.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{
    format_sd_status, gsettings_reset_command, render_hpwd_unit, render_nft_apply_script,
    render_nft_rollback_script, render_pq_server_unit, sd_notify, sd_notify_ready,
    sd_notify_status, sd_notify_stopping, sd_notify_watchdog, LinuxProxyGuard, LinuxProxyPlan,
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
        "ct state established,related accept", "ip daddr 198.51.100.9 udp dport 443 accept",
        "oifname \"hpw0\" udp dport 53 accept", "oifname != \"hpw0\" udp dport 53 counter drop",
        "oifname \"hpw0\" accept", "192.168.0.0/16", "fc00::/7", "udp sport 68 udp dport 67 accept",
    ] {
        assert!(script.contains(needle), "missing nft rule: {needle}");
    }
    assert_eq!(render_nft_rollback_script(), "table inet new_hpw_ks\ndelete table inet new_hpw_ks\n");

    let v6 = NftKillSwitchConfig {
        tun_ifname: "tun_v6-1".into(), server_port: 8443, server_proto_udp: false,
        server_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
        allow_lan: false, allow_dhcp: false, allow_dns_on_tun: false,
    };
    let s6 = render_nft_apply_script(&v6).expect("valid IPv6 config");
    assert!(s6.contains("ip6 daddr 2001:db8::7 tcp dport 8443 accept"));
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
    for ip in [IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V6(Ipv6Addr::UNSPECIFIED)] {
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
        "AmbientCapabilities=CAP_NET_ADMIN", "NoNewPrivileges=yes", "ProtectSystem=strict",
        "ProtectHome=yes", "PrivateTmp=yes", "MemoryDenyWriteExecute=yes",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX", "RestrictNamespaces=yes",
        "LockPersonality=yes", "WatchdogSec=30s", "Restart=on-failure", "MemoryMax=16M",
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
    assert!(srv.contains("DynamicUser=yes") && srv.contains("MemoryMax=32M"));
    assert!(srv.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE") && !srv.contains("CAP_NET_ADMIN"));
    assert!(srv.contains("RestrictAddressFamilies=AF_INET AF_INET6"));

    let mut bad = cfg.clone();
    bad.exec_path = "/usr/bin/hpwd\nExecStartPost=/bin/sh".into();
    assert!(matches!(render_hpwd_unit(&bad), Err(OsNetError::InvalidInput(_))));
    let mut bad_nul = cfg;
    bad_nul.session_id = "ok\0evil".into();
    assert!(matches!(render_hpwd_unit(&bad_nul), Err(OsNetError::InvalidInput(_))));
}

#[test]
fn linux_proxy_plan_and_sd_notify_validate_safely() {
    let plan = LinuxProxyPlan {
        http_proxy: Some("http://127.0.0.1:10809".into()),
        https_proxy: Some("http://[::1]:10809".into()),
        socks_proxy: Some("socks5://127.0.0.1:10808".into()),
        no_proxy: "localhost,127.0.0.1,::1".into(),
    };
    assert!(plan.render_env_exports().contains("export http_proxy='http://127.0.0.1:10809'"));
    let cmds = plan.gsettings_commands();
    assert!(cmds.iter().any(|c| c.as_slice() == ["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"]));
    assert!(cmds.iter().any(|c| c.as_slice() == ["gsettings", "set", "org.gnome.system.proxy.https", "host", "::1"]));
    let mut guard = LinuxProxyGuard::activate(&plan, true).expect("dry-run proxy guard");
    assert!(guard.is_active() && guard.is_dry_run());
    guard.restore().expect("restore");
    assert!(!guard.is_active());
    assert_eq!(LinuxProxyPlan::default().gsettings_commands(), vec![gsettings_reset_command()]);

    let bad = LinuxProxyPlan { http_proxy: Some("http://127.0.0.1:8080;id".into()), ..Default::default() };
    assert!(matches!(bad.validate(), Err(OsNetError::InvalidInput(_))));
    assert!(bad.render_env_exports().is_empty());

    assert_eq!(format_sd_status("Tunnel active").unwrap(), "STATUS=Tunnel active");
    assert!(matches!(format_sd_status("bad\nline"), Err(OsNetError::InvalidInput(_))));
    assert!(matches!(sd_notify(""), Err(OsNetError::InvalidInput(_))));
    assert!(matches!(sd_notify("READY=1\0"), Err(OsNetError::InvalidInput(_))));
    if std::env::var_os("NOTIFY_SOCKET").is_none() {
        assert!(!sd_notify_ready().unwrap() && !sd_notify_status("ok").unwrap());
        assert!(!sd_notify_watchdog().unwrap() && !sd_notify_stopping().unwrap());
    }
}
