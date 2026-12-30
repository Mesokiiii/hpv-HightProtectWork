//! Cross-platform process liveness probes for orphan journal detection.

/// Returns `true` if process `pid` is currently alive on this host.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    is_pid_alive_os(pid)
}

#[cfg(windows)]
fn is_pid_alive_os(pid: u32) -> bool {
    use crate::os::win32::ffi::constants::{
        ERROR_ACCESS_DENIED, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use crate::os::win32::ffi::kernel32::{CloseHandle, GetLastError, OpenProcess};
    use crate::os::win32::ffi::types::{BOOL, DWORD, HANDLE};

    const STILL_ACTIVE: DWORD = 259;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetExitCodeProcess(h_process: HANDLE, lp_exit_code: *mut DWORD) -> BOOL;
    }

    // SAFETY: `OpenProcess` probes process existence; handle is always closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        // SAFETY: `GetLastError` reads thread-local TEB status with no preconditions.
        return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
    }
    let mut exit_code: DWORD = 0;
    // SAFETY: `handle` is valid and `exit_code` is a valid aligned out-pointer.
    let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
    // SAFETY: `handle` is non-null and exclusively owned by this function.
    unsafe {
        let _ = CloseHandle(handle);
    }
    ok != 0 && exit_code == STILL_ACTIVE
}

#[cfg(target_os = "linux")]
fn is_pid_alive_os(pid: u32) -> bool {
    const EPERM: i32 = 1;
    const ESRCH: i32 = 3;

    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }

    let Ok(signed_pid) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: `kill(pid, 0)` with `pid >= 1` checks process existence without sending a signal.
    let rc = unsafe { kill(signed_pid, 0) };
    if rc == 0 {
        return true;
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(EPERM) => true,
        Some(ESRCH) => false,
        _ => false,
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn is_pid_alive_os(_pid: u32) -> bool {
    false
}
