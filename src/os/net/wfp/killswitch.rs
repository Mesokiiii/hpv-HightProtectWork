//! High-level crash-safe `KillSwitch` controller with zero-leak atomic re-arm & dry-run mode.

use super::builder::WfpTransactionBuilder;
pub use super::config::KillSwitchConfig;
use super::filters::WfpRuleSpec;
use super::guids::NEW_HPW_SUBLAYER_GUID;
use super::session::WfpDynamicSession;
use crate::os::net::{OsNetError, OsNetResult};

/// High-level VPN kill switch backed by a persistent dynamic kernel-cleaned WFP session.
///
/// - Re-arming swaps filters inside a **single atomic BFE transaction** (`replace_live`) so
///   there is ZERO plaintext leak window during server switches or Proxy<->TUN transitions.
/// - If re-arming fails, the previously armed session & filters remain intact (fail-closed).
/// - Dropping `KillSwitch` disarms cleanly and closes the dynamic WFP session.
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

    /// Arms or atomically re-arms the kill switch and returns the active filter rule count.
    pub fn arm(&mut self, config: &KillSwitchConfig) -> OsNetResult<usize> {
        if self.session.is_some() && (self.dry_run || config.dry_run) {
            return Err(OsNetError::InvalidState(
                "cannot switch between live WFP session and dry-run while armed",
            ));
        }
        if self.dry_run || config.dry_run {
            let builder = WfpTransactionBuilder::from_config(NEW_HPW_SUBLAYER_GUID, config);
            builder.validate()?;
            let rules = builder.rules().to_vec();
            let count = rules.len();
            self.filter_ids = (1..=(count as u64)).collect();
            self.active_rules = rules;
            self.armed = true;
            return Ok(count);
        }

        // Validate ruleset before opening or mutating any live kernel BFE session.
        let preview = WfpTransactionBuilder::from_config(NEW_HPW_SUBLAYER_GUID, config);
        preview.validate()?;

        if let Some(session) = self.session.as_mut() {
            // Atomic in-place swap on the persistent session: zero leak window, fail-closed!
            let builder = WfpTransactionBuilder::from_config(session.sublayer_key(), config);
            let new_ids = builder.replace_live(session, &self.filter_ids)?;
            let rules = builder.rules().to_vec();
            let count = rules.len();
            self.filter_ids = new_ids;
            self.active_rules = rules;
            self.armed = true;
            return Ok(count);
        }

        let mut session = WfpDynamicSession::open_default()?;
        let builder = WfpTransactionBuilder::from_config(session.sublayer_key(), config);
        let ids = builder.commit_live(&mut session)?;
        let rules = builder.rules().to_vec();
        let count = rules.len();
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
                    let _ = session.delete_filter_by_id_if_exists(id);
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
