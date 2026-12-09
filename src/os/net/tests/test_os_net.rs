//! Dry-run unit tests for WFP rule builder, KillSwitch state machine, and ProxyGuard.
//!
//! Strictly guaranteed NOT to mutate host Windows firewall or WinINet proxy settings.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::os::net::proxy::wininet_ffi::{PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY};
use crate::os::net::proxy::{ProxyGuard, ProxyMode, ProxyPlan, ProxySnapshot, DEFAULT_BYPASS_LIST};
use crate::os::net::wfp::{
    KillSwitch, KillSwitchConfig, WfpAction, WfpIpVersion, WfpRuleKind, WfpRuleSpec,
    WfpTransactionBuilder,
};
use crate::os::net::OsNetError;

#[test]
fn wfp_strict_vpn_ruleset_priorities_and_validation() {
    let servers = [
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    ];
    let builder = WfpTransactionBuilder::with_strict_vpn_ruleset(0x0006_0000_0000_0001, &servers, true, true);
    builder.validate().expect("strict VPN ruleset must validate");

    // 2 loopback + 2 TUN LUID + 2 VPN servers + 2 UDP/53 DNS blocks + 2 block-all egress = 10
    assert_eq!(builder.rules().len(), 10);
    let weights: Vec<u8> = builder.rules().iter().map(|r| r.weight).collect();
    assert_eq!(weights, vec![15, 15, 12, 12, 10, 10, 5, 5, 1, 1]);

    // Reject invalid zero LUID and oversized IPv4 CIDR prefix length.
    let bad_luid = WfpRuleSpec::allow_tun_luid(0, WfpIpVersion::V4);
    assert!(matches!(bad_luid.validate(), Err(OsNetError::InvalidInput(_))));

    let bad_prefix = WfpRuleSpec {
        name: "bad".to_string(),
        weight: 10,
        action: WfpAction::Permit,
        kind: WfpRuleKind::AllowRemoteIp {
            ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            prefix_len: 33,
            port: None,
            proto: None,
        },
    };
    assert!(matches!(bad_prefix.validate(), Err(OsNetError::InvalidInput(_))));
}

#[test]
fn killswitch_dry_run_arm_rearm_disarm_lifecycle() {
    let mut ks = KillSwitch::new_dry_run();
    assert!(!ks.is_armed());
    assert!(ks.is_dry_run());
    assert_eq!(ks.active_rules_count(), 0);

    let cfg = KillSwitchConfig::new(0x42, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]).with_dry_run(true);
    let installed = ks.arm(&cfg).expect("dry-run arm must succeed without admin");
    assert_eq!(installed, 9);
    assert!(ks.is_armed());
    assert_eq!(ks.active_rules_count(), 9);
    assert_eq!(ks.filter_ids().len(), 9);

    // Re-arming without DNS leak rules atomically replaces rule set.
    let cfg2 = KillSwitchConfig::new(0x42, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8))])
        .with_block_dns_leaks(false)
        .with_dry_run(true);
    let installed2 = ks.arm(&cfg2).expect("dry-run re-arm must succeed");
    assert_eq!(installed2, 7);
    assert_eq!(ks.active_rules_count(), 7);

    ks.disarm().expect("disarm must succeed");
    assert!(!ks.is_armed());
    assert_eq!(ks.active_rules_count(), 0);
}

#[test]
fn proxy_guard_dry_run_snapshot_restore_and_validation() {
    assert!(ProxyPlan::for_http_proxy("", "").is_err());
    assert!(ProxyPlan::for_http_proxy("127.0.0.1", "").is_err());
    assert!(ProxyPlan::for_http_proxy("127.0.0.1:0", "").is_err());
    assert!(ProxyPlan::for_http_proxy("127.0.0.1:8080\r\n", "").is_err());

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
