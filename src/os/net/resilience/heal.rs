//! Self-healing crash recovery engine restoring OS proxy, firewall, routes, and DNS state.

use std::path::Path;

use super::clock::current_boot_epoch_secs;
use super::dns_flush::{flush_os_dns_cache, DnsFlushStatus};
use super::heal_ops;
use super::journal::{
    NetStateJournal, FLAG_NFT_ARMED, FLAG_PROXY_MUTATED, FLAG_ROUTES_MUTATED, FLAG_WFP_ARMED,
};
use crate::os::net::OsNetError;

/// Structured report describing every action performed (or planned in `dry_run`) during healing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HealReport {
    pub journal_found: bool,
    pub orphan_pid: Option<u32>,
    pub proxy_restored: bool,
    pub firewall_cleaned: bool,
    pub routes_cleaned: bool,
    pub dns_flushed: bool,
    pub journal_cleared: bool,
    pub dry_run: bool,
    pub actions: Vec<String>,
}

impl HealReport {
    /// Formats a concise multi-line recovery summary for CLI output and daemon logs.
    pub fn format_summary(&self) -> String {
        let mode = if self.dry_run { "dry-run" } else { "live" };
        let orphan = self
            .orphan_pid
            .map_or_else(|| "none".to_owned(), |pid| format!("pid={pid}"));
        let mut out = format!(
            "Network heal ({mode}): journal_found={} orphan={orphan} proxy={} firewall={} routes={} dns={} cleared={}",
            self.journal_found,
            self.proxy_restored,
            self.firewall_cleaned,
            self.routes_cleaned,
            self.dns_flushed,
            self.journal_cleared,
        );
        for action in &self.actions {
            out.push_str("\n  - ");
            out.push_str(action);
        }
        out
    }
}

/// Inspects `net_state.journal` in `data_dir` and recovers orphaned OS networking mutations.
///
/// - Never disturbs a live healthy daemon unless `force == true`.
/// - When `dry_run == true`, performs zero OS mutations and leaves `net_state.journal` on disk.
pub fn heal_network_state(
    data_dir: &Path,
    force: bool,
    dry_run: bool,
) -> Result<HealReport, OsNetError> {
    let mut report = HealReport { dry_run, ..HealReport::default() };

    let journal = match NetStateJournal::load(data_dir) {
        Ok(opt) => opt,
        Err(e) if force => {
            report.journal_found = true;
            report.actions.push(format!("warn: corrupt journal ignored under --force: {e}"));
            None
        }
        Err(e) => return Err(e),
    };

    if let Some(ref j) = journal {
        report.journal_found = true;
        if !force && !j.is_orphaned(current_boot_epoch_secs()) {
            report.actions.push(format!(
                "active daemon pid={} owns network state; skipped",
                j.owner_pid
            ));
            return Ok(report);
        }
        report.orphan_pid = Some(j.owner_pid);
    } else if !force {
        report
            .actions
            .push("no stale net_state.journal found; network state clean".to_owned());
        return Ok(report);
    }

    let flags = journal.as_ref().map_or(0, |j| j.flags);

    if force || (flags & FLAG_PROXY_MUTATED) != 0 {
        report.proxy_restored =
            heal_ops::heal_proxy(journal.as_ref(), dry_run, &mut report.actions);
    }

    if force || (flags & (FLAG_WFP_ARMED | FLAG_NFT_ARMED)) != 0 {
        report.firewall_cleaned = heal_ops::heal_firewall(dry_run, &mut report.actions);
    }

    if force || (flags & FLAG_ROUTES_MUTATED) != 0 {
        let srv = journal
            .as_ref()
            .map(|j| j.server_ip.as_str())
            .filter(|s| !s.is_empty());
        report.routes_cleaned = heal_ops::heal_routes(srv, dry_run, &mut report.actions);
    }

    match flush_os_dns_cache(dry_run) {
        DnsFlushStatus::Flushed => {
            report.dns_flushed = true;
            report.actions.push(if dry_run {
                "dry-run: flush OS DNS resolver cache".to_owned()
            } else {
                "flushed OS DNS resolver cache".to_owned()
            });
        }
        DnsFlushStatus::NotNeeded => {
            report.dns_flushed = true;
            report.actions.push("OS DNS cache flush not needed".to_owned());
        }
        DnsFlushStatus::Unavailable => {
            report.actions.push("warn: OS DNS cache flush unavailable".to_owned());
        }
    }

    if report.journal_found {
        if dry_run {
            report
                .actions
                .push("dry-run: would remove net_state.journal".to_owned());
        } else {
            NetStateJournal::remove(data_dir)?;
            report.journal_cleared = true;
            report.actions.push("removed net_state.journal".to_owned());
        }
    }

    Ok(report)
}
