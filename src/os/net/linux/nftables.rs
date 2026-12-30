//! Atomic Linux `nftables` anti-leak Kill-Switch generator and RAII guard.

use std::fmt::Write as _;
use std::net::IpAddr;

use super::nftables_exec::run_nft_script;
use crate::os::net::{OsNetError, OsNetResult};

/// Dedicated `inet` table owned exclusively by the `new_hpw` kill-switch.
pub const NFT_TABLE_NAME: &str = "new_hpw_ks";

/// Configuration for the Linux `nftables` egress anti-leak Kill-Switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftKillSwitchConfig {
    pub tun_ifname: String,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub server_proto_udp: bool,
    pub allow_lan: bool,
    pub allow_dhcp: bool,
    pub allow_dns_on_tun: bool,
}

impl NftKillSwitchConfig {
    /// Strictly validates interface name, VPN endpoint IP, and port to prevent `nft` injection.
    pub fn validate(&self) -> OsNetResult<()> {
        let b = self.tun_ifname.as_bytes();
        if b.is_empty() || b.len() > 15 { return Err(OsNetError::InvalidInput("tun_ifname length must be in 1..=15")); }
        if !b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
            return Err(OsNetError::InvalidInput("tun_ifname may only contain [A-Za-z0-9_-]"));
        }
        if self.server_port == 0 { return Err(OsNetError::InvalidInput("server_port must be in 1..=65535")); }
        if self.server_ip.is_unspecified() { return Err(OsNetError::InvalidInput("server_ip must not be unspecified")); }
        if matches!(self.server_ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
            return Err(OsNetError::InvalidInput("server_ip must not be IPv4-mapped IPv6"));
        }
        Ok(())
    }
}

/// Renders an atomic `nft -f -` script that idempotently replaces `table inet new_hpw_ks`.
pub fn render_nft_apply_script(cfg: &NftKillSwitchConfig) -> OsNetResult<String> {
    cfg.validate()?;
    let fam = if cfg.server_ip.is_ipv4() { "ip" } else { "ip6" };
    let proto = if cfg.server_proto_udp { "udp" } else { "tcp" };
    let tun = &cfg.tun_ifname;
    let mut s = String::with_capacity(768);
    let _ = write!(
        s,
        "table inet {NFT_TABLE_NAME}\n\
         delete table inet {NFT_TABLE_NAME}\n\
         table inet {NFT_TABLE_NAME} {{\n\
         \x20   chain output {{\n\
         \x20       type filter hook output priority 0; policy drop;\n\
         \x20       oifname \"lo\" accept\n\
         \x20       oifname != \"{tun}\" udp dport 53 counter drop\n\
         \x20       oifname != \"{tun}\" tcp dport 53 counter drop\n\
         \x20       oifname != \"{tun}\" udp dport 853 counter drop\n\
         \x20       oifname != \"{tun}\" tcp dport 853 counter drop\n\
         \x20       oifname \"{tun}\" ct state established,related accept\n\
         \x20       {fam} daddr {ip} {proto} dport {port} ct state established,related accept\n\
         \x20       {fam} daddr {ip} {proto} dport {port} accept\n",
        ip = cfg.server_ip, port = cfg.server_port
    );
    if cfg.allow_dns_on_tun {
        let _ = write!(
            s,
            "        oifname \"{tun}\" udp dport 53 accept\n\
             \x20       oifname \"{tun}\" tcp dport 53 accept\n\
             \x20       oifname \"{tun}\" udp dport 853 accept\n\
             \x20       oifname \"{tun}\" tcp dport 853 accept\n"
        );
    }
    let _ = writeln!(s, "        oifname \"{tun}\" accept");
    if cfg.allow_lan {
        s.push_str(
            "        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept\n\
             \x20       ip6 daddr { fc00::/7, fe80::/10 } accept\n",
        );
    }
    if cfg.allow_dhcp {
        s.push_str(
            "        ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept\n\
             \x20       ip6 daddr { ff02::1:2, fe80::/10 } udp sport 546 udp dport 547 accept\n\
             \x20       ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n",
        );
    }
    s.push_str("        counter drop\n    }\n}\n");
    Ok(s)
}

/// Renders an idempotent atomic rollback script removing `table inet new_hpw_ks`.
pub fn render_nft_rollback_script() -> &'static str {
    "table inet new_hpw_ks\ndelete table inet new_hpw_ks\n"
}

/// RAII guard owning an active Linux `nftables` Kill-Switch table.
#[derive(Debug)]
pub struct NftKillSwitch {
    armed: bool,
    dry_run: bool,
    rendered_script: String,
}

impl NftKillSwitch {
    /// Applies the kill-switch ruleset (or captures it without mutating kernel when `dry_run`).
    pub fn activate(cfg: &NftKillSwitchConfig, dry_run: bool) -> OsNetResult<Self> {
        let script = render_nft_apply_script(cfg)?;
        if !dry_run { run_nft_script(&script)?; }
        Ok(Self { armed: true, dry_run, rendered_script: script })
    }

    pub fn is_armed(&self) -> bool { self.armed }
    pub fn is_dry_run(&self) -> bool { self.dry_run }
    pub fn rendered_script(&self) -> &str { &self.rendered_script }

    /// Atomically removes the kill-switch table if currently armed.
    pub fn disarm(&mut self) -> OsNetResult<()> {
        if self.armed && !self.dry_run {
            run_nft_script(render_nft_rollback_script())?;
        }
        self.armed = false;
        Ok(())
    }
}

impl Drop for NftKillSwitch {
    fn drop(&mut self) {
        if self.armed && !self.dry_run {
            let _ = run_nft_script(render_nft_rollback_script());
        }
        self.armed = false;
    }
}
