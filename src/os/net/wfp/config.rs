//! Declarative `KillSwitchConfig` describing permitted traffic while WFP Kill Switch is armed.

use std::net::IpAddr;
use std::path::PathBuf;

/// Configuration describing traffic permitted while the WFP kill switch is armed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillSwitchConfig {
    /// Active TUN/Wintun interface `NET_LUID` (0 in Proxy mode or full lockdown).
    pub tun_luid: u64,
    /// Remote VPN server endpoint IPs (IPv4 and/or IPv6) allowed to bypass egress block.
    pub vpn_servers: Vec<IpAddr>,
    /// Verified executable paths (e.g. `xray.exe`) permitted via `FWPM_CONDITION_ALE_APP_ID`.
    pub allowed_app_paths: Vec<PathBuf>,
    /// Allow RFC1918 / link-local / ULA LAN traffic (evaluated strictly below DNS-leak block).
    pub allow_lan: bool,
    /// Allow DHCPv4 (`68<->67`), scoped DHCPv6 (`546<->547`), and IPv6 ICMPv6 NDP (`133..=136`).
    pub allow_dhcp: bool,
    /// Explicitly block non-TUN UDP/TCP ports 53 & 853 (DNS + DoT/DoQ) above LAN rules.
    pub block_dns_leaks: bool,
    /// Allow IPv4 & IPv6 loopback traffic (`127.0.0.0/8`, `::1`, local-to-local proxy relay).
    pub allow_loopback: bool,
    /// When `true`, validates & simulates rules in memory without touching kernel WFP.
    pub dry_run: bool,
}

impl KillSwitchConfig {
    /// Creates a strict VPN kill-switch config (DHCP + DNS-leak block + loopback enabled by default).
    pub fn new(tun_luid: u64, vpn_servers: Vec<IpAddr>) -> Self {
        Self {
            tun_luid,
            vpn_servers,
            allowed_app_paths: Vec::new(),
            allow_lan: false,
            allow_dhcp: true,
            block_dns_leaks: true,
            allow_loopback: true,
            dry_run: false,
        }
    }

    #[inline]
    pub const fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    #[inline]
    pub const fn with_block_dns_leaks(mut self, enabled: bool) -> Self {
        self.block_dns_leaks = enabled;
        self
    }

    #[inline]
    pub const fn with_allow_loopback(mut self, enabled: bool) -> Self {
        self.allow_loopback = enabled;
        self
    }

    #[inline]
    pub const fn with_allow_lan(mut self, enabled: bool) -> Self {
        self.allow_lan = enabled;
        self
    }

    #[inline]
    pub const fn with_allow_dhcp(mut self, enabled: bool) -> Self {
        self.allow_dhcp = enabled;
        self
    }

    #[inline]
    pub fn with_allowed_app_paths(mut self, paths: Vec<PathBuf>) -> Self {
        self.allowed_app_paths = paths;
        self
    }

    #[inline]
    pub fn with_allowed_app(mut self, path: impl Into<PathBuf>) -> Self {
        self.allowed_app_paths.push(path.into());
        self
    }
}
