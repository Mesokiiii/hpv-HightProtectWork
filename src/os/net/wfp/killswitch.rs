//! High-level crash-safe `KillSwitch` controller with Admin-free dry-run simulation mode.

use std::net::IpAddr;

use super::builder::WfpTransactionBuilder;
use super::filters::WfpRuleSpec;
use super::session::WfpDynamicSession;
use crate::os::net::OsNetResult;

/// Configuration describing traffic permitted while the kill switch is armed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillSwitchConfig {
    /// Active TUN/Wintun interface LUID (0 omits TUN allow rules for full lockdown).
    pub tun_luid: u64,
    /// Remote VPN server endpoint IPs allowed to bypass the egress block.
    pub vpn_servers: Vec<IpAddr>,
    /// Explicitly block non-TUN UDP/53 DNS leaks.
    pub block_dns_leaks: bool,
    /// Allow IPv4 & IPv6 loopback traffic (`127.0.0.0/8`, `::1`).
    pub allow_loopback: bool,
    /// When `true`, validates & simulates rules in memory without touching kernel WFP.
    pub dry_run: bool,
}

impl KillSwitchConfig {
    pub fn new(tun_luid: u64, vpn_servers: Vec<IpAddr>) -> Self {
        Self { tun_luid, vpn_servers, block_dns_leaks: true, allow_loopback: true, dry_run: false }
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
}

/// High-level VPN kill switch backed by a dynamic kernel-cleaned WFP session.
///
/// Dropping `KillSwitch` automatically disarms it and closes the dynamic WFP session.
pub struct KillSwitch {
    armed: bool,
    dry_run: bool,
    session: Option<WfpDynamicSession>,
    filter_ids: Vec<u64>,
    active_rules: Vec<WfpRuleSpec>,
}

impl KillSwitch {
    #[inline]
    pub const fn new(dry_run: bool) -> Self {
        Self { armed: false, dry_run, session: None, filter_ids: Vec::new(), active_rules: Vec::new() }
    }

    /// Creates a live WFP-backed kill switch (requires Administrator/LocalSystem at `arm`).
    #[inline]
    pub const fn new_live() -> Self { Self::new(false) }

    /// Creates a pure in-memory dry-run kill switch (safe for tests without Admin).
    #[inline]
    pub const fn new_dry_run() -> Self { Self::new(true) }

    /// Arms (or atomically re-arms) the kill switch and returns active filter rule count.
    pub fn arm(&mut self, config: &KillSwitchConfig) -> OsNetResult<usize> {
        let builder = WfpTransactionBuilder::with_strict_vpn_ruleset(
            config.tun_luid,
            &config.vpn_servers,
            config.block_dns_leaks,
            config.allow_loopback,
        );
        builder.validate()?;
        if self.armed {
            self.disarm()?;
        }
        let rules = builder.rules().to_vec();
        let count = rules.len();
        if self.dry_run || config.dry_run {
            self.filter_ids = (1..=(count as u64)).collect();
            self.active_rules = rules;
            self.armed = true;
            return Ok(count);
        }
        let mut session = WfpDynamicSession::open_default()?;
        let ids = builder.commit_live(&mut session)?;
        self.session = Some(session);
        self.filter_ids = ids;
        self.active_rules = rules;
        self.armed = true;
        Ok(count)
    }

    /// Disarms the kill switch, deleting all dynamic WFP filters and closing BFE session.
    pub fn disarm(&mut self) -> OsNetResult<()> {
        if let Some(mut session) = self.session.take() {
            if session.begin_transaction().is_ok() {
                for &id in &self.filter_ids {
                    let _ = session.delete_filter_by_id(id);
                }
                let _ = session.commit_transaction();
            }
            drop(session);
        }
        self.filter_ids.clear();
        self.active_rules.clear();
        self.armed = false;
        Ok(())
    }

    #[inline]
    pub const fn is_armed(&self) -> bool { self.armed }
    #[inline]
    pub const fn is_dry_run(&self) -> bool { self.dry_run }
    #[inline]
    pub fn active_rules_count(&self) -> usize { self.active_rules.len() }
    #[inline]
    pub fn active_rules(&self) -> &[WfpRuleSpec] { &self.active_rules }
    #[inline]
    pub fn filter_ids(&self) -> &[u64] { &self.filter_ids }
}

impl Default for KillSwitch {
    #[inline]
    fn default() -> Self { Self::new_live() }
}

impl Drop for KillSwitch {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.disarm();
        }
    }
}
