//! Declarative WFP filter descriptors (`WfpRuleSpec`) with strict `FWP_UINT8` (`0..=15`) weights.
//!
//! All filters in HPW's dynamic sublayer (`0xFFFF`) MUST use `FWP_UINT8` exclusively: mixing
//! `FWP_UINT64` breaks ordering because BFE places `FWP_UINT8` in bits `63..60` of `effectiveWeight`.

use std::net::IpAddr;
use std::path::PathBuf;

use super::app_id::normalize_wfp_app_path;
pub use super::builder::WfpTransactionBuilder;
use super::guids::IPPROTO_UDP;
use crate::os::net::{validate_win32_str, OsNetError, OsNetResult};

/// Terminating WFP filter verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpAction { Permit, Block }

/// IP address family selecting V4 vs V6 ALE layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpIpVersion { V4, V6 }

/// ALE connection direction selecting `ALE_AUTH_CONNECT` vs `ALE_AUTH_RECV_ACCEPT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpDirection { Outbound, Inbound }

/// Typed filter predicate for strict-route VPN kill-switch rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WfpRuleKind {
    AllowLoopback { ip_version: WfpIpVersion, direction: WfpDirection },
    AllowInterfaceLuid { luid: u64, ip_version: WfpIpVersion, direction: WfpDirection },
    AllowRemoteIp { ip: IpAddr, prefix_len: u8, port: Option<u16>, proto: Option<u8>, direction: WfpDirection },
    AllowApp { exe_path: PathBuf, ip_version: WfpIpVersion, remote_cidr: Option<(IpAddr, u8)>, direction: WfpDirection },
    AllowDhcp { ip_version: WfpIpVersion, direction: WfpDirection, remote_cidr: Option<(IpAddr, u8)> },
    AllowIcmpv6Ndp { icmp_type: u16, direction: WfpDirection, remote_cidr: Option<(IpAddr, u8)> },
    BlockDnsLeak { ip_version: WfpIpVersion, proto: u8, port: u16 },
    BlockAllEgress { ip_version: WfpIpVersion, direction: WfpDirection },
}

/// Validated high-level WFP filter specification with descending `0..=15` `FWP_UINT8` priority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpRuleSpec {
    pub name: String,
    pub weight: u8,
    pub action: WfpAction,
    pub kind: WfpRuleKind,
}

impl WfpRuleSpec {
    /// Weight 15: permit local loopback traffic (`127.0.0.0/8`, `::1`, local proxy relay).
    pub fn allow_loopback(ip_version: WfpIpVersion) -> Self { Self::allow_loopback_dir(ip_version, WfpDirection::Outbound) }
    pub fn allow_loopback_dir(ip_version: WfpIpVersion, direction: WfpDirection) -> Self {
        Self { name: format!("new_hpw allow loopback {ip_version:?} {direction:?}"), weight: 15, action: WfpAction::Permit, kind: WfpRuleKind::AllowLoopback { ip_version, direction } }
    }

    /// Weight 14: permit traffic routed through the active Wintun/TUN interface `NET_LUID`.
    pub fn allow_tun_luid(luid: u64, ip_version: WfpIpVersion) -> Self { Self::allow_tun_luid_dir(luid, ip_version, WfpDirection::Outbound) }
    pub fn allow_tun_luid_dir(luid: u64, ip_version: WfpIpVersion, direction: WfpDirection) -> Self {
        Self { name: format!("new_hpw allow TUN LUID {ip_version:?} {direction:?}"), weight: 14, action: WfpAction::Permit, kind: WfpRuleKind::AllowInterfaceLuid { luid, ip_version, direction } }
    }

    /// Weight 12: permit encrypted tunnel transport directly to a configured VPN server IP.
    pub fn allow_vpn_server(ip: IpAddr, port: Option<u16>, proto: Option<u8>) -> Self { Self::allow_vpn_server_dir(ip, port, proto, WfpDirection::Outbound) }
    pub fn allow_vpn_server_dir(ip: IpAddr, port: Option<u16>, proto: Option<u8>, direction: WfpDirection) -> Self {
        let prefix_len = if ip.is_ipv4() { 32 } else { 128 };
        Self { name: format!("new_hpw allow VPN server {ip} {direction:?}"), weight: 12, action: WfpAction::Permit, kind: WfpRuleKind::AllowRemoteIp { ip, prefix_len, port, proto, direction } }
    }

    /// Weight 9: block non-TUN UDP/53 DNS leaks (evaluated above LAN weight 6, below TUN weight 14).
    pub fn block_udp_dns_leak(ip_version: WfpIpVersion) -> Self { Self::block_dns_port(ip_version, IPPROTO_UDP, 53) }
    /// Weight 9: block non-TUN DNS / DoT / DoQ leak traffic (`proto` + `port` 53 or 853).
    pub fn block_dns_port(ip_version: WfpIpVersion, proto: u8, port: u16) -> Self {
        Self { name: format!("new_hpw block DNS leak p{proto}:{port} {ip_version:?}"), weight: 9, action: WfpAction::Block, kind: WfpRuleKind::BlockDnsLeak { ip_version, proto, port } }
    }

    /// Weight 1: default-deny catch-all blocking all other outbound or inbound connections.
    pub fn block_all_egress(ip_version: WfpIpVersion) -> Self { Self::block_all_dir(ip_version, WfpDirection::Outbound) }
    pub fn block_all_dir(ip_version: WfpIpVersion, direction: WfpDirection) -> Self {
        Self { name: format!("new_hpw block all {ip_version:?} {direction:?}"), weight: 1, action: WfpAction::Block, kind: WfpRuleKind::BlockAllEgress { ip_version, direction } }
    }

    #[inline]
    pub const fn ip_version(&self) -> WfpIpVersion {
        match &self.kind {
            WfpRuleKind::AllowLoopback { ip_version, .. } | WfpRuleKind::AllowInterfaceLuid { ip_version, .. }
            | WfpRuleKind::AllowApp { ip_version, .. } | WfpRuleKind::AllowDhcp { ip_version, .. }
            | WfpRuleKind::BlockDnsLeak { ip_version, .. } | WfpRuleKind::BlockAllEgress { ip_version, .. } => *ip_version,
            WfpRuleKind::AllowIcmpv6Ndp { .. } => WfpIpVersion::V6,
            WfpRuleKind::AllowRemoteIp { ip: IpAddr::V4(_), .. } => WfpIpVersion::V4,
            WfpRuleKind::AllowRemoteIp { ip: IpAddr::V6(_), .. } => WfpIpVersion::V6,
        }
    }

    #[inline]
    pub const fn direction(&self) -> WfpDirection {
        match &self.kind {
            WfpRuleKind::AllowLoopback { direction, .. } | WfpRuleKind::AllowInterfaceLuid { direction, .. }
            | WfpRuleKind::AllowRemoteIp { direction, .. } | WfpRuleKind::AllowApp { direction, .. }
            | WfpRuleKind::AllowDhcp { direction, .. } | WfpRuleKind::AllowIcmpv6Ndp { direction, .. }
            | WfpRuleKind::BlockAllEgress { direction, .. } => *direction,
            WfpRuleKind::BlockDnsLeak { .. } => WfpDirection::Outbound,
        }
    }

    /// Validates rule invariants (`weight <= 15`, non-zero LUID, valid CIDR, safe NDP types).
    pub fn validate(&self) -> OsNetResult<()> {
        validate_win32_str(&self.name, "WFP rule name must be non-empty without NUL")?;
        if self.weight > 15 { return Err(OsNetError::InvalidInput("WFP uint8 weight must be in 0..=15")); }
        match &self.kind {
            WfpRuleKind::AllowInterfaceLuid { luid: 0, .. } => Err(OsNetError::InvalidInput("TUN interface LUID must be non-zero")),
            WfpRuleKind::AllowRemoteIp { ip, prefix_len, .. } => validate_cidr(*ip, *prefix_len),
            WfpRuleKind::AllowApp { exe_path, ip_version, remote_cidr, .. } => {
                let _ = normalize_wfp_app_path(exe_path)?;
                validate_opt_cidr(*ip_version, *remote_cidr)
            }
            WfpRuleKind::AllowDhcp { ip_version, remote_cidr, .. } => validate_opt_cidr(*ip_version, *remote_cidr),
            WfpRuleKind::AllowIcmpv6Ndp { icmp_type, remote_cidr, .. } => {
                if !matches!(icmp_type, 133..=136) {
                    return Err(OsNetError::InvalidInput("ICMPv6 NDP type must be in 133..=136 (137 Redirect blocked)"));
                }
                validate_opt_cidr(WfpIpVersion::V6, *remote_cidr)
            }
            WfpRuleKind::BlockDnsLeak { port: 0, .. } => Err(OsNetError::InvalidInput("DNS leak port must be non-zero")),
            _ => Ok(()),
        }
    }
}

fn validate_opt_cidr(ip_version: WfpIpVersion, cidr: Option<(IpAddr, u8)>) -> OsNetResult<()> {
    if let Some((ip, pfx)) = cidr {
        validate_cidr(ip, pfx)?;
        if ip.is_ipv4() != (ip_version == WfpIpVersion::V4) {
            return Err(OsNetError::InvalidInput("WFP rule remote IP family mismatch"));
        }
    }
    Ok(())
}

fn validate_cidr(ip: IpAddr, prefix_len: u8) -> OsNetResult<()> {
    match ip {
        IpAddr::V4(_) if prefix_len > 32 => Err(OsNetError::InvalidInput("IPv4 prefix length must be <= 32")),
        IpAddr::V6(_) if prefix_len > 128 => Err(OsNetError::InvalidInput("IPv6 prefix length must be <= 128")),
        _ => Ok(()),
    }
}
