//! Windows OS networking & service control integrations (WFP, WinINet proxy, SCM, LUA autostart).
//!
//! Pure Rust `std` + raw Win32 FFI with zero external crates.

pub mod linux;
pub mod proxy;
pub mod resilience;
pub mod service;
pub mod tun_os;
pub mod wfp;
#[cfg(windows)]
pub(crate) mod win_sys32;

#[cfg(test)]
mod tests;

use core::fmt;

use crate::os::win32::ffi::constants::ERROR_ACCESS_DENIED;
#[cfg(windows)]
use crate::os::win32::ffi::kernel32::GetLastError;

pub use linux::{
    gsettings_reset_command, render_hpwd_unit, render_nft_apply_script, render_nft_rollback_script,
    render_pq_server_unit, sd_notify, sd_notify_ready, sd_notify_status, sd_notify_stopping,
    sd_notify_watchdog, LinuxProxyGuard, LinuxProxyPlan, NftKillSwitch, NftKillSwitchConfig,
    SystemdUnitConfig, NFT_TABLE_NAME,
};
pub use proxy::{ProxyGuard, ProxyMode, ProxyPlan, ProxySnapshot};
pub use resilience::{
    current_boot_epoch_secs, flush_os_dns_cache, heal_network_state, install_signal_handlers,
    is_shutdown_signaled, read_dual_clock, shutdown_signal_reason, ClockSample, DnsFlushStatus,
    FailPolicy, HealReport, NetResilienceFsm, NetStateJournal, ResilienceAction, ResilienceConfig,
    ResilienceEvent, ResilienceState, ShutdownReason, SleepDetector, WakeEvent,
};
pub use service::{AutoStart, AutoStartPlan, ServiceControl, ServiceController, ServiceState};
pub use wfp::{
    format_wfp_error, KillSwitch, KillSwitchConfig, WfpAction, WfpDirection, WfpDynamicSession,
    WfpIpVersion, WfpRuleKind, WfpRuleSpec, WfpTransactionBuilder,
};

/// Result alias for `os::net` operations.
pub type OsNetResult<T> = Result<T, OsNetError>;

/// Unified error type for Windows WFP, system proxy, SCM, and autostart operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsNetError {
    /// Required OS system DLL or exported symbol could not be loaded.
    LibraryUnavailable(&'static str),
    /// Operation requires Administrator / LocalSystem privileges (`ERROR_ACCESS_DENIED`).
    AccessDenied(&'static str),
    /// Raw Win32 / RPC / WFP error code with operation context.
    Win32 { op: &'static str, code: u32 },
    /// Caller provided an invalid argument (e.g. embedded NUL, bad host:port, empty name).
    InvalidInput(&'static str),
    /// Invalid lifecycle state machine transition.
    InvalidState(&'static str),
    /// OS I/O or subprocess failure with operation context.
    Io { op: &'static str, detail: String },
    /// Operation is not supported on this platform.
    UnsupportedPlatform,
}

impl OsNetError {
    /// Builds an OS I/O error with operation context.
    #[inline]
    pub fn io(op: &'static str, err: impl fmt::Display) -> Self {
        Self::Io { op, detail: err.to_string() }
    }
    /// Converts a Win32 / WFP status code into `OsNetError`, elevating access-denied codes.
    #[inline]
    pub const fn from_win32(op: &'static str, code: u32) -> Self {
        if code == ERROR_ACCESS_DENIED || code == wfp::errors::E_ACCESSDENIED {
            Self::AccessDenied(op)
        } else {
            Self::Win32 { op, code }
        }
    }

    /// Captures thread-local `GetLastError()` for the given Win32 operation.
    #[cfg(windows)]
    #[inline]
    pub fn last_error(op: &'static str) -> Self {
        // SAFETY: `GetLastError` reads thread-local TEB status with no preconditions.
        let code = unsafe { GetLastError() };
        Self::from_win32(op, code)
    }

    /// Non-Windows fallback returning `UnsupportedPlatform`.
    #[cfg(not(windows))]
    #[inline]
    pub fn last_error(_op: &'static str) -> Self {
        Self::UnsupportedPlatform
    }

    /// Returns the underlying Win32 error code if present.
    #[inline]
    pub const fn win32_code(&self) -> Option<u32> {
        match self {
            Self::Win32 { code, .. } => Some(*code),
            Self::AccessDenied(_) => Some(ERROR_ACCESS_DENIED),
            _ => None,
        }
    }
}

impl fmt::Display for OsNetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LibraryUnavailable(lib) => write!(f, "system library unavailable: {lib}"),
            Self::AccessDenied(op) => write!(f, "access denied during {op} (elevation required)"),
            Self::Win32 { op, code } => write!(f, "win32 error 0x{code:08x} ({code}) during {op}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid state transition: {msg}"),
            Self::Io { op, detail } => write!(f, "os I/O error during {op}: {detail}"),
            Self::UnsupportedPlatform => write!(f, "operation is not supported on this platform"),
        }
    }
}

impl std::error::Error for OsNetError {}

/// Validates that a string is non-empty and free of embedded NUL bytes for Win32 `*W` APIs.
#[inline]
pub(crate) fn validate_win32_str(s: &str, err_msg: &'static str) -> OsNetResult<()> {
    if s.is_empty() || s.as_bytes().contains(&0) {
        return Err(OsNetError::InvalidInput(err_msg));
    }
    Ok(())
}
