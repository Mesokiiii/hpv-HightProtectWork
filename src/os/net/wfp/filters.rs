//! Declarative WFP filter descriptors (`WfpRuleSpec`) with descending weight priorities.

use std::net::IpAddr;

pub use super::builder::WfpTransactionBuilder;
use super::guids::IPPROTO_UDP;
use crate::os::net::{validate_win32_str, OsNetError, OsNetResult};

/// Terminating WFP filter verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpAction {
    Permit,
    Block,
}

/// IP address family selecting `ALE_AUTH_CONNECT_V4` vs `ALE_AUTH_CONNECT_V6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpIpVersion {
    V4,
    V6,
}

/// Typed filter predicate for strict-route VPN kill-switch rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpRuleKind {
    AllowLoopback { ip_version: WfpIpVersion },
    AllowInterfaceLuid { luid: u64, ip_version: WfpIpVersion },
    AllowRemoteIp { ip: IpAddr, prefix_len: u8, port: Option<u16>, proto: Option<u8> },
    BlockDnsLeak { ip_version: WfpIpVersion, proto: u8 },
    BlockAllEgress { ip_version: WfpIpVersion },
}

/// Validated high-level WFP filter specification with descending `0..=15` weight priority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpRuleSpec {
    pub name: String,
    pub weight: u8,
    pub action: WfpAction,
    pub kind: WfpRuleKind,
}

impl WfpRuleSpec {
    /// Weight 15: permit local loopback traffic (`127.0.0.0/8` or `::1`).
    pub fn allow_loopback(ip_version: WfpIpVersion) -> Self {
        let name = match ip_version {
            WfpIpVersion::V4 => "new_hpw allow loopback v4",
            WfpIpVersion::V6 => "new_hpw allow loopback v6",
        };
        Self { name: name.to_string(), weight: 15, action: WfpAction::Permit, kind: WfpRuleKind::AllowLoopback { ip_version } }
    }

    /// Weight 12: permit all egress routed through the active Wintun/TUN interface LUID.
    pub fn allow_tun_luid(luid: u64, ip_version: WfpIpVersion) -> Self {
        let name = match ip_version {
            WfpIpVersion::V4 => "new_hpw allow TUN LUID v4",
            WfpIpVersion::V6 => "new_hpw allow TUN LUID v6",
        };
        Self { name: name.to_string(), weight: 12, action: WfpAction::Permit, kind: WfpRuleKind::AllowInterfaceLuid { luid, ip_version } }
    }

    /// Weight 10: permit encrypted tunnel transport directly to a configured VPN server IP.
    pub fn allow_vpn_server(ip: IpAddr, port: Option<u16>, proto: Option<u8>) -> Self {
        let prefix_len = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self {
            name: format!("new_hpw allow VPN server {ip}"),
            weight: 10,
            action: WfpAction::Permit,
            kind: WfpRuleKind::AllowRemoteIp { ip, prefix_len, port, proto },
        }
    }

    /// Weight 5: block non-TUN UDP/53 DNS leaks (evaluated below TUN weight 12).
    pub fn block_udp_dns_leak(ip_version: WfpIpVersion) -> Self {
        let name = match ip_version {
            WfpIpVersion::V4 => "new_hpw block UDP53 DNS leak v4",
            WfpIpVersion::V6 => "new_hpw block UDP53 DNS leak v6",
        };
        Self {
            name: name.to_string(),
            weight: 5,
            action: WfpAction::Block,
            kind: WfpRuleKind::BlockDnsLeak { ip_version, proto: IPPROTO_UDP },
        }
    }

    /// Weight 1: default-deny catch-all blocking all other outbound connections.
    pub fn block_all_egress(ip_version: WfpIpVersion) -> Self {
        let name = match ip_version {
            WfpIpVersion::V4 => "new_hpw block all egress v4",
            WfpIpVersion::V6 => "new_hpw block all egress v6",
        };
        Self { name: name.to_string(), weight: 1, action: WfpAction::Block, kind: WfpRuleKind::BlockAllEgress { ip_version } }
    }

    #[inline]
    pub const fn ip_version(&self) -> WfpIpVersion {
        match self.kind {
            WfpRuleKind::AllowLoopback { ip_version }
            | WfpRuleKind::AllowInterfaceLuid { ip_version, .. }
            | WfpRuleKind::BlockDnsLeak { ip_version, .. }
            | WfpRuleKind::BlockAllEgress { ip_version } => ip_version,
            WfpRuleKind::AllowRemoteIp { ip: IpAddr::V4(_), .. } => WfpIpVersion::V4,
            WfpRuleKind::AllowRemoteIp { ip: IpAddr::V6(_), .. } => WfpIpVersion::V6,
        }
    }

    /// Validates rule invariants (name, weight <= 15, non-zero LUID, valid CIDR prefix).
    pub fn validate(&self) -> OsNetResult<()> {
        validate_win32_str(&self.name, "WFP rule name must be non-empty without NUL")?;
        if self.weight > 15 {
            return Err(OsNetError::InvalidInput("WFP uint8 weight must be in 0..=15"));
        }
        match self.kind {
            WfpRuleKind::AllowInterfaceLuid { luid: 0, .. } => {
                Err(OsNetError::InvalidInput("TUN interface LUID must be non-zero"))
            }
            WfpRuleKind::AllowRemoteIp { ip: IpAddr::V4(_), prefix_len, .. } if prefix_len > 32 => {
                Err(OsNetError::InvalidInput("IPv4 prefix length must be <= 32"))
            }
            WfpRuleKind::AllowRemoteIp { ip: IpAddr::V6(_), prefix_len, .. } if prefix_len > 128 => {
                Err(OsNetError::InvalidInput("IPv6 prefix length must be <= 128"))
            }
            _ => Ok(()),
        }
    }
}
