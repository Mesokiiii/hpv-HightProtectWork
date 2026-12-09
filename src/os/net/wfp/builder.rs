//! Atomic WFP transaction builder installing sublayer + filters with automatic rollback.

use std::net::IpAddr;

use super::compile::apply_rule;
use super::filters::{WfpIpVersion, WfpRuleSpec};
use super::guids::NEW_HPW_SUBLAYER_GUID;
use super::session::WfpDynamicSession;
use crate::os::net::{validate_win32_str, OsNetError, OsNetResult};
use crate::os::win32::ffi::types::GUID;

/// Atomic WFP sublayer + filter transaction builder.
#[derive(Debug, Clone)]
pub struct WfpTransactionBuilder {
    sublayer_key: GUID,
    sublayer_name: String,
    sublayer_weight: u16,
    rules: Vec<WfpRuleSpec>,
}

impl WfpTransactionBuilder {
    /// Creates an empty transaction builder targeting `sublayer_key`.
    pub fn new(sublayer_key: GUID, sublayer_name: impl Into<String>) -> Self {
        Self {
            sublayer_key,
            sublayer_name: sublayer_name.into(),
            sublayer_weight: 0xFFFF,
            rules: Vec::new(),
        }
    }

    /// Builds the dual-stack IPv4 + IPv6 strict-route VPN ruleset.
    pub fn with_strict_vpn_ruleset(
        tun_luid: u64,
        vpn_servers: &[IpAddr],
        block_dns_leaks: bool,
        allow_loopback: bool,
    ) -> Self {
        let mut b = Self::new(NEW_HPW_SUBLAYER_GUID, "new_hpw Strict Route Sublayer");
        if allow_loopback {
            b.push_rule(WfpRuleSpec::allow_loopback(WfpIpVersion::V4));
            b.push_rule(WfpRuleSpec::allow_loopback(WfpIpVersion::V6));
        }
        if tun_luid != 0 {
            b.push_rule(WfpRuleSpec::allow_tun_luid(tun_luid, WfpIpVersion::V4));
            b.push_rule(WfpRuleSpec::allow_tun_luid(tun_luid, WfpIpVersion::V6));
        }
        for &ip in vpn_servers {
            b.push_rule(WfpRuleSpec::allow_vpn_server(ip, None, None));
        }
        if block_dns_leaks {
            b.push_rule(WfpRuleSpec::block_udp_dns_leak(WfpIpVersion::V4));
            b.push_rule(WfpRuleSpec::block_udp_dns_leak(WfpIpVersion::V6));
        }
        b.push_rule(WfpRuleSpec::block_all_egress(WfpIpVersion::V4));
        b.push_rule(WfpRuleSpec::block_all_egress(WfpIpVersion::V6));
        b
    }

    #[inline]
    pub fn add_rule(mut self, rule: WfpRuleSpec) -> Self {
        self.rules.push(rule);
        self
    }

    #[inline]
    pub fn push_rule(&mut self, rule: WfpRuleSpec) {
        self.rules.push(rule);
    }

    #[inline]
    pub fn rules(&self) -> &[WfpRuleSpec] {
        &self.rules
    }

    #[inline]
    pub const fn sublayer_key(&self) -> GUID {
        self.sublayer_key
    }

    /// Validates sublayer metadata and every queued rule before starting a BFE transaction.
    pub fn validate(&self) -> OsNetResult<()> {
        validate_win32_str(&self.sublayer_name, "WFP sublayer name must be non-empty without NUL")?;
        if self.rules.is_empty() {
            return Err(OsNetError::InvalidInput("WFP transaction requires at least one rule"));
        }
        for rule in &self.rules {
            rule.validate()?;
        }
        Ok(())
    }

    /// Executes an atomic BFE transaction, aborting and rolling back on any error.
    pub fn commit_live(&self, session: &mut WfpDynamicSession) -> OsNetResult<Vec<u64>> {
        self.validate()?;
        session.begin_transaction()?;
        let outcome = (|| -> OsNetResult<Vec<u64>> {
            session.register_sublayer(
                self.sublayer_key,
                &self.sublayer_name,
                "new_hpw dynamic sublayer",
                self.sublayer_weight,
            )?;
            let mut ids = Vec::with_capacity(self.rules.len());
            for rule in &self.rules {
                ids.push(apply_rule(session, self.sublayer_key, rule)?);
            }
            Ok(ids)
        })();
        match outcome {
            Ok(ids) => {
                session.commit_transaction()?;
                Ok(ids)
            }
            Err(err) => {
                let _ = session.abort_transaction();
                Err(err)
            }
        }
    }
}
