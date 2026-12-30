//! Platform-specific OS signal installation (`SetConsoleCtrlHandler` on Windows, `sigaction` on Linux).

#[cfg(windows)]
pub(super) fn install_impl() -> bool {
    use core::sync::atomic::Ordering;
    use super::signals::{ShutdownReason, SHUTDOWN_REASON};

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

    // SAFETY: `win_ctrl_handler` uses only lock-free atomics and matches `PHANDLER_ROUTINE`.
    unsafe { SetConsoleCtrlHandler(Some(win_ctrl_handler), 1) != 0 }
}

#[cfg(target_os = "linux")]
pub(super) fn install_impl() -> bool {
    use core::ffi::c_int;
    use core::ptr;
    use core::sync::atomic::Ordering;
    use super::signals::{ShutdownReason, SHUTDOWN_REASON};

    const SIGHUP: c_int = 1;
    const SIGINT: c_int = 2;
    const SIGTERM: c_int = 15;

    #[repr(C)]
    struct SigAction {
        sa_handler: extern "C" fn(c_int),
        sa_mask: [usize; 128 / core::mem::size_of::<usize>()],
        sa_flags: c_int,
        sa_restorer: Option<unsafe extern "C" fn()>,
    }

    extern "C" {
        fn sigemptyset(set: *mut usize) -> c_int;
        fn sigaction(sig: c_int, act: *const SigAction, oldact: *mut SigAction) -> c_int;
    }

    extern "C" fn linux_signal_handler(sig: c_int) {
        let reason = if sig == SIGINT { ShutdownReason::Interrupt } else { ShutdownReason::Terminate };
        SHUTDOWN_REASON.store(reason as u8, Ordering::SeqCst);
    }

    let mut act = SigAction {
        sa_handler: linux_signal_handler,
        sa_mask: [0; 128 / core::mem::size_of::<usize>()],
        sa_flags: 0, // Explicitly omit SA_RESTART so blocking syscalls wake with EINTR.
        sa_restorer: None,
    };
    // SAFETY: `act` matches glibc/musl Linux `struct sigaction` and handler is async-signal-safe.
    unsafe {
        if sigemptyset(act.sa_mask.as_mut_ptr()) != 0 {
            return false;
        }
        sigaction(SIGTERM, &act, ptr::null_mut()) == 0
            && sigaction(SIGINT, &act, ptr::null_mut()) == 0
            && sigaction(SIGHUP, &act, ptr::null_mut()) == 0
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(super) fn install_impl() -> bool { true }
