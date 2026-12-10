//! Atomic WFP transaction builder installing or atomically replacing filters with rollback.

use std::net::IpAddr;

use super::compile::apply_rule;
use super::config::KillSwitchConfig;
use super::filters::WfpRuleSpec;
use super::guids::NEW_HPW_SUBLAYER_GUID;
use super::ruleset::build_vpn_ruleset;
use super::session::WfpDynamicSession;
use crate::os::net::{validate_win32_str, OsNetError, OsNetResult};
use crate::os::win32::ffi::types::GUID;

/// Atomic WFP sublayer + filter transaction builder.
///
/// Uses sublayer weight `0xFFFF` (highest possible `u16`, evaluated ahead of Windows Firewall's
/// `FWPM_SUBLAYER_UNIVERSAL` at `0x8000`). Terminating `FWP_ACTION_BLOCK` in this sublayer cannot
/// be overridden by lower sublayers, while `FWP_ACTION_PERMIT` with `flags = 0` stays a soft
/// permit so Defender/Windows Firewall explicit block rules remain honored.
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

    /// Builds the full dual-stack, bidirectional ruleset from `cfg` for `sublayer_key`.
    #[inline]
    pub fn from_config(sublayer_key: GUID, cfg: &KillSwitchConfig) -> Self {
        build_vpn_ruleset(sublayer_key, cfg)
    }

    /// Builds the dual-stack IPv4 + IPv6 strict-route VPN ruleset (backwards-compatible helper).
    pub fn with_strict_vpn_ruleset(
        tun_luid: u64,
        vpn_servers: &[IpAddr],
        block_dns_leaks: bool,
        allow_loopback: bool,
    ) -> Self {
        let cfg = KillSwitchConfig::new(tun_luid, vpn_servers.to_vec())
            .with_block_dns_leaks(block_dns_leaks)
            .with_allow_loopback(allow_loopback);
        build_vpn_ruleset(NEW_HPW_SUBLAYER_GUID, &cfg)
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

    /// Executes an atomic BFE transaction installing all queued rules.
    #[inline]
    pub fn commit_live(&self, session: &mut WfpDynamicSession) -> OsNetResult<Vec<u64>> {
        self.replace_live(session, &[])
    }

    /// Atomically installs all queued rules and deletes `old_ids` in a SINGLE BFE transaction.
    ///
    /// - New filters are added **before** `old_ids` are deleted -> zero plaintext leak window.
    /// - Tolerates `FWP_E_FILTER_NOT_FOUND` on `old_ids` so stale IDs never wedge updates.
    /// - On any failure, aborts the transaction so previous filters stay 100% intact (fail-closed).
    pub fn replace_live(
        &self,
        session: &mut WfpDynamicSession,
        old_ids: &[u64],
    ) -> OsNetResult<Vec<u64>> {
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
            for &old_id in old_ids {
                session.delete_filter_by_id_if_exists(old_id)?;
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
