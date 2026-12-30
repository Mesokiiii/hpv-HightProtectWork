//! Dual-stack, bidirectional WFP Kill-Switch ruleset composer (`CONNECT` + `RECV_ACCEPT`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::builder::WfpTransactionBuilder;
use super::config::KillSwitchConfig;
use super::filters::{WfpAction, WfpDirection, WfpIpVersion, WfpRuleKind, WfpRuleSpec};
use super::guids::{IPPROTO_TCP, IPPROTO_UDP};
use crate::os::win32::ffi::types::GUID;

const DIRS: [WfpDirection; 2] = [WfpDirection::Outbound, WfpDirection::Inbound];
const V4_V6: [WfpIpVersion; 2] = [WfpIpVersion::V4, WfpIpVersion::V6];

/// Composes the full hardened dual-stack Kill-Switch ruleset for `cfg`:
/// - Weight 15: Loopback (`CONNECT` + `RECV_ACCEPT`, V4 + V6)
/// - Weight 14: Active TUN `NET_LUID` (`CONNECT` + `RECV_ACCEPT`, V4 + V6)
/// - Weight 13: Scoped DHCPv4 (`255.255.255.255/32` out; broadcast/private/LL in), DHCPv6, NDP (`fe80::/10`, `ff02::/16`)
/// - Weight 12: Verified `allowed_app_paths` (`xray.exe`) + `vpn_servers` (`CONNECT` + `RECV_ACCEPT`)
/// - Weight  9: DNS / DoT / DoQ leak blocks (UDP/TCP 53 & 853, strictly above LAN)
/// - Weight  6: Optional RFC1918 / link-local / ULA LAN access
/// - Weight  1: Default-deny catch-all (`CONNECT` + `RECV_ACCEPT`, V4 + V6)
pub fn build_vpn_ruleset(sublayer_key: GUID, cfg: &KillSwitchConfig) -> WfpTransactionBuilder {
    let mut b = WfpTransactionBuilder::new(sublayer_key, "new_hpw Strict Route Sublayer");

    if cfg.allow_loopback {
        for v in V4_V6 { for d in DIRS { b.push_rule(WfpRuleSpec::allow_loopback_dir(v, d)); } }
    }
    if cfg.tun_luid != 0 {
        for v in V4_V6 { for d in DIRS { b.push_rule(WfpRuleSpec::allow_tun_luid_dir(cfg.tun_luid, v, d)); } }
    }
    if cfg.allow_dhcp {
        push_dhcp_and_ndp_rules(&mut b);
    }
    push_app_and_server_rules(&mut b, cfg);

    if cfg.block_dns_leaks {
        for v in V4_V6 {
            for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                b.push_rule(WfpRuleSpec::block_dns_port(v, proto, 53));
                b.push_rule(WfpRuleSpec::block_dns_port(v, proto, 853));
            }
        }
    }
    if cfg.allow_lan {
        push_lan_rules(&mut b);
    }
    for v in V4_V6 { for d in DIRS { b.push_rule(WfpRuleSpec::block_all_dir(v, d)); } }
    b
}

#[inline]
fn permit(name: String, weight: u8, kind: WfpRuleKind) -> WfpRuleSpec {
    WfpRuleSpec { name, weight, action: WfpAction::Permit, kind }
}

fn push_dhcp_and_ndp_rules(b: &mut WfpTransactionBuilder) {
    // DHCPv4: outbound strictly broadcast 255.255.255.255/32; inbound limited to broadcast + private/LL servers (no public IP).
    let v4_bcast = (IpAddr::V4(Ipv4Addr::BROADCAST), 32u8);
    b.push_rule(permit("new_hpw allow DHCPv4 Outbound".into(), 13,
        WfpRuleKind::AllowDhcp { ip_version: WfpIpVersion::V4, direction: WfpDirection::Outbound, remote_cidr: Some(v4_bcast) }));
    for cidr in [
        v4_bcast,
        (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
        (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
        (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
        (IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
    ] {
        b.push_rule(permit(format!("new_hpw allow DHCPv4 Inbound {}/{}", cidr.0, cidr.1), 13,
            WfpRuleKind::AllowDhcp { ip_version: WfpIpVersion::V4, direction: WfpDirection::Inbound, remote_cidr: Some(cidr) }));
    }
    // DHCPv6 (RFC 8415): scoped to ff02::1:2/128 (outbound) and fe80::/10 (outbound & inbound).
    let all_dhcp_v6 = (IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2)), 128u8);
    let link_local_v6 = (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10u8);
    let link_mcast_v6 = (IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0)), 16u8);
    b.push_rule(permit("new_hpw allow DHCPv6 multicast Outbound".into(), 13,
        WfpRuleKind::AllowDhcp { ip_version: WfpIpVersion::V6, direction: WfpDirection::Outbound, remote_cidr: Some(all_dhcp_v6) }));
    for d in DIRS {
        b.push_rule(permit(format!("new_hpw allow DHCPv6 link-local {d:?}"), 13,
            WfpRuleKind::AllowDhcp { ip_version: WfpIpVersion::V6, direction: d, remote_cidr: Some(link_local_v6) }));
    }
    // IPv6 ICMPv6 NDP (RFC 4861): strictly scoped to fe80::/10 / ff02::/16; Redirect(137) blocked.
    for (dir, icmp_type, cidr) in [
        (WfpDirection::Outbound, 133u16, link_mcast_v6),
        (WfpDirection::Outbound, 135, link_local_v6), (WfpDirection::Outbound, 135, link_mcast_v6),
        (WfpDirection::Outbound, 136, link_local_v6), (WfpDirection::Outbound, 136, link_mcast_v6),
        (WfpDirection::Inbound, 134, link_local_v6),
        (WfpDirection::Inbound, 135, link_local_v6), (WfpDirection::Inbound, 135, link_mcast_v6),
        (WfpDirection::Inbound, 136, link_local_v6), (WfpDirection::Inbound, 136, link_mcast_v6),
    ] {
        b.push_rule(permit(format!("new_hpw allow ICMPv6 NDP {icmp_type} {dir:?}"), 13,
            WfpRuleKind::AllowIcmpv6Ndp { icmp_type, direction: dir, remote_cidr: Some(cidr) }));
    }
}

fn push_app_and_server_rules(b: &mut WfpTransactionBuilder, cfg: &KillSwitchConfig) {
    if cfg.allowed_app_paths.is_empty() {
        for &ip in &cfg.vpn_servers {
            for d in DIRS { b.push_rule(WfpRuleSpec::allow_vpn_server_dir(ip, None, None, d)); }
        }
        return;
    }
    // Proxy mode (`tun_luid == 0`) or TUN without static IPs: permit verified `xray.exe` AppId
    // on V4+V6 (both CONNECT & RECV_ACCEPT) so DoH/CDN/domain bootstrap never deadlocks while
    // every other process (Telegram/games/dnscache leaks) remains hard-blocked.
    let scope_to_servers = cfg.tun_luid != 0 && !cfg.vpn_servers.is_empty();
    for path in &cfg.allowed_app_paths {
        if scope_to_servers {
            for &ip in &cfg.vpn_servers {
                let (v, pfx) = if ip.is_ipv4() { (WfpIpVersion::V4, 32) } else { (WfpIpVersion::V6, 128) };
                for d in DIRS {
                    b.push_rule(permit(format!("new_hpw allow app -> {ip} {d:?}"), 12,
                        WfpRuleKind::AllowApp { exe_path: path.clone(), ip_version: v, remote_cidr: Some((ip, pfx)), direction: d }));
                }
            }
        } else {
            for v in V4_V6 {
                for d in DIRS {
                    b.push_rule(permit(format!("new_hpw allow app {v:?} {d:?}"), 12,
                        WfpRuleKind::AllowApp { exe_path: path.clone(), ip_version: v, remote_cidr: None, direction: d }));
                }
            }
        }
    }
}

fn push_lan_rules(b: &mut WfpTransactionBuilder) {
    let cidrs: [(IpAddr, u8); 6] = [
        (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
        (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
        (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
        (IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
        (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
        (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
    ];
    for (ip, prefix_len) in cidrs {
        for d in DIRS {
            b.push_rule(permit(format!("new_hpw allow LAN {ip}/{prefix_len} {d:?}"), 6,
                WfpRuleKind::AllowRemoteIp { ip, prefix_len, port: None, proto: None, direction: d }));
        }
    }
}
