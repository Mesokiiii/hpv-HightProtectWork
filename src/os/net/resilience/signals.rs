//! Lock-free, async-signal-safe OS termination and suspend signal guard.
//!
//! Captures Windows console/logoff/shutdown events (`SetConsoleCtrlHandler`) and POSIX
//! signals (`SIGTERM`, `SIGINT`, `SIGHUP`) into a single global `AtomicU8`.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// Reason an OS termination or suspend signal was observed.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownReason {
    None = 0,
    Interrupt = 1,
    Terminate = 2,
    SystemShutdown = 3,
    Suspend = 4,
}

impl ShutdownReason {
    /// Converts a raw atomic discriminant back into [`ShutdownReason`].
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Interrupt,
            2 => Self::Terminate,
            3 => Self::SystemShutdown,
            4 => Self::Suspend,
            _ => Self::None,
        }
    }
}

pub(super) static SHUTDOWN_REASON: AtomicU8 = AtomicU8::new(ShutdownReason::None as u8);
static HANDLER_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Installs OS-native termination signal handlers idempotently.
pub fn install_signal_handlers() -> bool {
    if HANDLER_INSTALLED.swap(true, Ordering::SeqCst) {
        return true;
    }
    let ok = super::signals_platform::install_impl();
    if !ok {
        HANDLER_INSTALLED.store(false, Ordering::SeqCst);
    }
    ok
}

/// Returns the most recently recorded [`ShutdownReason`].
#[inline]
pub fn shutdown_signal_reason() -> ShutdownReason {
    ShutdownReason::from_u8(SHUTDOWN_REASON.load(Ordering::Acquire))
}

/// Returns `true` if any non-`None` shutdown or suspend signal has been recorded.
#[inline]
pub fn is_shutdown_signaled() -> bool {
    SHUTDOWN_REASON.load(Ordering::Acquire) != ShutdownReason::None as u8
}

/// Atomically records a [`ShutdownReason`] (usable by power callbacks and unit tests).
#[inline]
pub fn trigger_shutdown_reason(reason: ShutdownReason) {
    SHUTDOWN_REASON.store(reason as u8, Ordering::SeqCst);
}

/// Resets the global shutdown signal state back to [`ShutdownReason::None`] for unit tests.
#[inline]
pub fn reset_shutdown_signal_for_test() {
    SHUTDOWN_REASON.store(ShutdownReason::None as u8, Ordering::SeqCst);
}
