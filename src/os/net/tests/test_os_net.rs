//! Dry-run unit tests for WFP ruleset composer, KillSwitch state machine, and ProxyGuard.
//!
//! Strictly guaranteed NOT to mutate host Windows firewall or WinINet proxy settings.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use crate::os::net::proxy::wininet_ffi::{PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY};
use crate::os::net::proxy::{ProxyGuard, ProxyMode, ProxyPlan, ProxySnapshot, DEFAULT_BYPASS_LIST};
use crate::os::net::wfp::{
    KillSwitch, KillSwitchConfig, WfpAction, WfpDirection, WfpIpVersion, WfpRuleKind, WfpRuleSpec,
    WfpTransactionBuilder,
};
use crate::os::net::OsNetError;

#[test]
fn wfp_strict_vpn_ruleset_priorities_ndp_dhcp_dns_and_validation() {
    let servers = vec![
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    ];
    let cfg = KillSwitchConfig::new(0x0035_0000_0000_0001, servers)
        .with_allowed_app(r"C:\hpw\xray.exe")
        .with_allow_lan(true)
        .with_dry_run(true);
    let builder = WfpTransactionBuilder::from_config(crate::os::net::wfp::guids::NEW_HPW_SUBLAYER_GUID, &cfg);
    builder.validate().expect("full TUN + AppId + LAN + DHCP + NDP ruleset must validate");

    let rules = builder.rules();
    // Strictly non-increasing FWP_UINT8 weights (15 -> 14 -> 13 -> 12 -> 9 -> 6 -> 1)
    assert!(rules.windows(2).all(|w| w[0].weight >= w[1].weight && w[0].weight <= 15));
    // Verify RECV_ACCEPT mirroring for AppId+server (UDP/QUIC/WG replies) & TUN LUID
    let app_in = rules.iter().filter(|r| matches!(r.kind, WfpRuleKind::AllowApp { direction: WfpDirection::Inbound, remote_cidr: Some(_), .. })).count();
    let app_out = rules.iter().filter(|r| matches!(r.kind, WfpRuleKind::AllowApp { direction: WfpDirection::Outbound, remote_cidr: Some(_), .. })).count();
    assert_eq!((app_out, app_in), (2, 2));
    // Verify DHCPv4 outbound is strictly 255.255.255.255/32 and no DHCP rule is unscoped.
    let v4_bcast = (IpAddr::V4(Ipv4Addr::BROADCAST), 32u8);
    assert!(rules.iter().filter(|r| matches!(r.kind, WfpRuleKind::AllowDhcp { .. })).all(|r| matches!(r.kind, WfpRuleKind::AllowDhcp { remote_cidr: Some(_), .. })));
    assert!(rules.iter().any(|r| matches!(r.kind, WfpRuleKind::AllowDhcp { ip_version: WfpIpVersion::V4, direction: WfpDirection::Outbound, remote_cidr: Some(c) } if c == v4_bcast)));
    // Verify ICMPv6 NDP 133..=136 (never 137) strictly scoped to fe80::/10 or ff02::/16.
    let ndp_ll = (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10u8);
    let ndp_mc = (IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0)), 16u8);
    let ndp_rules: Vec<_> = rules.iter().filter_map(|r| match r.kind { WfpRuleKind::AllowIcmpv6Ndp { icmp_type, remote_cidr, .. } => Some((icmp_type, remote_cidr)), _ => None }).collect();
    assert_eq!(ndp_rules.len(), 10);
    assert!(ndp_rules.iter().all(|(t, c)| matches!(t, 133..=136) && (*c == Some(ndp_ll) || *c == Some(ndp_mc))));
    // Verify DNS/DoT/DoQ (53 & 853, UDP+TCP, V4+V6) weight 9 strictly outranks LAN weight 6
    let dns_rules: Vec<_> = rules.iter().filter(|r| matches!(r.kind, WfpRuleKind::BlockDnsLeak { .. })).collect();
    let lan_rules: Vec<_> = rules.iter().filter(|r| r.weight == 6 && r.action == WfpAction::Permit).collect();
    assert_eq!(dns_rules.len(), 8);
    assert_eq!(lan_rules.len(), 12);
    assert!(dns_rules.iter().all(|r| r.weight == 9 && r.action == WfpAction::Block));

    // Reject zero LUID, invalid CIDR, weight > 15, and ICMPv6 Redirect (137)
    assert!(matches!(WfpRuleSpec::allow_tun_luid(0, WfpIpVersion::V4).validate(), Err(OsNetError::InvalidInput(_))));
    let bad_ndp = WfpRuleSpec { name: "bad-ndp".into(), weight: 13, action: WfpAction::Permit, kind: WfpRuleKind::AllowIcmpv6Ndp { icmp_type: 137, direction: WfpDirection::Inbound, remote_cidr: Some(ndp_ll) } };
    assert!(matches!(bad_ndp.validate(), Err(OsNetError::InvalidInput(_))));
    let bad_weight = WfpRuleSpec { name: "bad-w".into(), weight: 16, action: WfpAction::Block, kind: WfpRuleKind::BlockAllEgress { ip_version: WfpIpVersion::V4, direction: WfpDirection::Outbound } };
    assert!(matches!(bad_weight.validate(), Err(OsNetError::InvalidInput(_))));
}

#[test]
fn proxy_mode_allows_xray_app_id_bidirectionally_without_tun_luid() {
    let cfg = KillSwitchConfig::new(0, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))])
        .with_allowed_app(PathBuf::from(r"C:\hpw\xray.exe"))
        .with_dry_run(true);
    let mut ks = KillSwitch::new_dry_run();
    let count = ks.arm(&cfg).expect("proxy-mode dry-run arm must succeed");
    assert!(count > 0);
    // No TUN LUID rules when tun_luid == 0, and AppId permits xray.exe on V4+V6 Outbound & Inbound
    assert!(!ks.active_rules().iter().any(|r| matches!(r.kind, WfpRuleKind::AllowInterfaceLuid { .. })));
    let app_rules = ks.active_rules().iter().filter(|r| matches!(r.kind, WfpRuleKind::AllowApp { remote_cidr: None, .. })).count();
    assert_eq!(app_rules, 4);
}

#[test]
fn killswitch_dry_run_arm_rearm_fail_closed_and_disarm_lifecycle() {
    let mut ks = KillSwitch::new_dry_run();
    assert!(!ks.is_armed());
    assert!(ks.is_dry_run());
    assert_eq!(ks.active_rules_count(), 0);

    let cfg = KillSwitchConfig::new(0x42, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]).with_dry_run(true);
    let installed = ks.arm(&cfg).expect("dry-run arm must succeed without admin");
    assert!(ks.is_armed());
    assert_eq!(ks.active_rules_count(), installed);
    assert_eq!(ks.filter_ids().len(), installed);

    // Invalid re-arm (empty app path) must fail-closed, preserving previous rules intact!
    let bad_cfg = KillSwitchConfig::new(0x42, Vec::new()).with_allowed_app("").with_dry_run(true);
    assert!(ks.arm(&bad_cfg).is_err());
    assert!(ks.is_armed());
    assert_eq!(ks.active_rules_count(), installed);

    // Re-arming without DNS leak rules atomically replaces rule set (8 fewer DNS rules).
    let cfg2 = KillSwitchConfig::new(0x42, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8))])
        .with_block_dns_leaks(false)
        .with_dry_run(true);
    let installed2 = ks.arm(&cfg2).expect("dry-run re-arm must succeed");
    assert_eq!(installed - installed2, 8);
    assert_eq!(ks.active_rules_count(), installed2);

    ks.disarm().expect("disarm must succeed");
    assert!(!ks.is_armed());
    assert_eq!(ks.active_rules_count(), 0);
}

#[test]
fn proxy_guard_dry_run_snapshot_restore_and_validation() {
    for bad in ["", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:8080\r\n", "::1:8080", "[::1:8080", "127.0.0.1]:8080", "127.0.0.1:80\"80", "a<b>:80", "a\\b:80", "a?b:80", "a#b:80", "a,b:80"] {
        assert!(ProxyPlan::for_http_proxy(bad, "").is_err(), "expected err for {bad}");
    }

    let initial = ProxySnapshot::http_proxy("10.0.0.2:3128", "corp.local");
    let mut guard = ProxyGuard::new_dry_run(initial.clone());
    assert!(!guard.is_active());

    guard.enable_http_proxy("127.0.0.1:10809", "").expect("enable dry-run proxy");
    assert!(guard.is_active());
    assert_eq!(guard.original_snapshot(), Some(&initial));
    assert_eq!(
        guard.current_snapshot().mode(),
        ProxyMode::HttpProxy {
            server: "127.0.0.1:10809".to_string(),
            bypass: DEFAULT_BYPASS_LIST.to_string(),
        }
    );

    guard.restore_original().expect("restore original snapshot");
    assert!(!guard.is_active());
    assert_eq!(guard.current_snapshot(), &initial);

    guard.enable_http_proxy("[::1]:10809", "localhost").expect("enable IPv6 proxy");
    assert_eq!(guard.current_snapshot().flags, PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY);
    guard.disable_direct().expect("disable direct");
    assert_eq!(guard.current_snapshot().mode(), ProxyMode::Direct);
    assert_eq!(guard.current_snapshot().flags, PROXY_TYPE_DIRECT);
    assert_eq!(guard.dry_run_history().len(), 4);
}
