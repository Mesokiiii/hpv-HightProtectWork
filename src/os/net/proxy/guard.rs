//! Crash-safe RAII `ProxyGuard` managing WinINet system HTTP proxy settings.
//!
//! Automatically restores direct mode (`PROXY_TYPE_DIRECT`) on `Drop` if active.

use super::restore::{ProxyPlan, ProxySnapshot};
use super::wininet_ops::{apply_plan_live, query_snapshot_live};
use crate::os::net::OsNetResult;

/// Crash-safe RAII guard for Windows system HTTP proxy settings via WinINet.
///
/// Supports both live WinINet mode (`ProxyGuard::new`) and pure in-memory dry-run mode
/// (`ProxyGuard::new_dry_run`) so unit tests never mutate the host OS proxy settings.
pub struct ProxyGuard {
    dry_run: bool,
    active: bool,
    original: Option<ProxySnapshot>,
    current: ProxySnapshot,
    dry_run_log: Vec<ProxyPlan>,
}

impl ProxyGuard {
    /// Creates a live WinINet proxy guard (inactive until `enable_http_proxy` is called).
    pub fn new() -> Self {
        Self {
            dry_run: false,
            active: false,
            original: None,
            current: ProxySnapshot::direct(),
            dry_run_log: Vec::new(),
        }
    }

    /// Creates a pure in-memory dry-run proxy guard starting from `initial` snapshot.
    pub fn new_dry_run(initial: ProxySnapshot) -> Self {
        Self {
            dry_run: true,
            active: false,
            original: None,
            current: initial,
            dry_run_log: Vec::new(),
        }
    }

    /// Enables the Windows system HTTP proxy (`host_port`, e.g. `"127.0.0.1:10809"`) and bypass list.
    ///
    /// Captures the prior system proxy snapshot once before the first mutation.
    pub fn enable_http_proxy(&mut self, host_port: &str, bypass: &str) -> OsNetResult<()> {
        let plan = ProxyPlan::for_http_proxy(host_port, bypass)?;
        if self.original.is_none() {
            let captured = if self.dry_run {
                self.current.clone()
            } else {
                query_snapshot_live().unwrap_or_else(|_| ProxySnapshot::direct())
            };
            self.original = Some(captured);
        }
        self.apply_plan(plan)?;
        self.active = true;
        Ok(())
    }

    /// Disables the system proxy and restores direct mode (`PROXY_TYPE_DIRECT`).
    pub fn disable_direct(&mut self) -> OsNetResult<()> {
        let plan = ProxyPlan::for_direct();
        self.apply_plan(plan)?;
        self.active = false;
        Ok(())
    }

    /// Restores the originally captured proxy snapshot (or direct mode if none was captured).
    pub fn restore_original(&mut self) -> OsNetResult<()> {
        let plan = match &self.original {
            Some(snap) => ProxyPlan::for_restore(snap),
            None => ProxyPlan::for_direct(),
        };
        self.apply_plan(plan)?;
        self.active = false;
        Ok(())
    }

    /// Queries live WinINet settings (or returns simulated state in dry-run mode).
    pub fn query_current(&self) -> OsNetResult<ProxySnapshot> {
        if self.dry_run {
            Ok(self.current.clone())
        } else {
            query_snapshot_live()
        }
    }

    fn apply_plan(&mut self, plan: ProxyPlan) -> OsNetResult<()> {
        if self.dry_run {
            self.current = plan.to_snapshot();
            self.dry_run_log.push(plan);
            return Ok(());
        }
        apply_plan_live(&plan)?;
        self.current = plan.to_snapshot();
        Ok(())
    }

    #[inline]
    pub const fn is_active(&self) -> bool { self.active }
    #[inline]
    pub const fn is_dry_run(&self) -> bool { self.dry_run }
    #[inline]
    pub fn current_snapshot(&self) -> &ProxySnapshot { &self.current }
    #[inline]
    pub fn original_snapshot(&self) -> Option<&ProxySnapshot> { self.original.as_ref() }
    #[inline]
    pub fn dry_run_history(&self) -> &[ProxyPlan] { &self.dry_run_log }
}

impl Default for ProxyGuard {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ProxyGuard {
    fn drop(&mut self) {
        if self.active {
            // Crash-safe RAII cleanup: always restore direct mode automatically on drop.
            let _ = self.disable_direct();
        }
    }
}
