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

static SHUTDOWN_REASON: AtomicU8 = AtomicU8::new(ShutdownReason::None as u8);
static HANDLER_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Installs OS-native termination signal handlers idempotently.
pub fn install_signal_handlers() -> bool {
    if HANDLER_INSTALLED.swap(true, Ordering::SeqCst) {
        return true;
    }
    let ok = platform::install_impl();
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

#[cfg(windows)]
mod platform {
    use core::sync::atomic::Ordering;
    use super::{ShutdownReason, SHUTDOWN_REASON};

    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;
    const CTRL_CLOSE_EVENT: u32 = 2;
    const CTRL_LOGOFF_EVENT: u32 = 5;
    const CTRL_SHUTDOWN_EVENT: u32 = 6;

    #[allow(non_snake_case)]
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(
            handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    unsafe extern "system" fn win_ctrl_handler(ctrl_type: u32) -> i32 {
        match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT => {
                SHUTDOWN_REASON.store(ShutdownReason::Interrupt as u8, Ordering::SeqCst);
                1
            }
            CTRL_CLOSE_EVENT => {
                SHUTDOWN_REASON.store(ShutdownReason::Terminate as u8, Ordering::SeqCst);
                0
            }
            CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
                SHUTDOWN_REASON.store(ShutdownReason::SystemShutdown as u8, Ordering::SeqCst);
                0
            }
            _ => 0,
        }
    }

    pub(super) fn install_impl() -> bool {
        // SAFETY: `win_ctrl_handler` uses only lock-free atomics and matches `PHANDLER_ROUTINE`.
        unsafe { SetConsoleCtrlHandler(Some(win_ctrl_handler), 1) != 0 }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use core::sync::atomic::Ordering;
    use super::{ShutdownReason, SHUTDOWN_REASON};

    const SIGHUP: i32 = 1;
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    const SIG_ERR: usize = usize::MAX;

    extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }

    extern "C" fn linux_signal_handler(sig: i32) {
        let reason = if sig == SIGINT { ShutdownReason::Interrupt } else { ShutdownReason::Terminate };
        SHUTDOWN_REASON.store(reason as u8, Ordering::SeqCst);
    }

    pub(super) fn install_impl() -> bool {
        // SAFETY: `linux_signal_handler` is async-signal-safe (single atomic store).
        unsafe {
            signal(SIGTERM, linux_signal_handler) != SIG_ERR
                && signal(SIGINT, linux_signal_handler) != SIG_ERR
                && signal(SIGHUP, linux_signal_handler) != SIG_ERR
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    pub(super) fn install_impl() -> bool { true }
}
