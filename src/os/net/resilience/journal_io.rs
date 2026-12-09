//! Atomic journal filesystem I/O and cross-platform process liveness probes.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::os::net::OsNetError;

/// On-disk crash-recovery network state journal filename inside `data_dir`.
pub const JOURNAL_FILE_NAME: &str = "net_state.journal";

const JOURNAL_TMP_NAME: &str = "net_state.journal.tmp";

/// Returns the canonical path to `net_state.journal` inside `data_dir`.
#[inline]
pub fn journal_path(data_dir: &Path) -> PathBuf {
    data_dir.join(JOURNAL_FILE_NAME)
}

/// Atomically writes `bytes` to `net_state.journal` via `tmp` + `sync_all()` + `fs::rename`.
pub(crate) fn write_atomic(data_dir: &Path, bytes: &[u8]) -> Result<PathBuf, OsNetError> {
    fs::create_dir_all(data_dir).map_err(|e| OsNetError::io("journal create_dir_all", e))?;
    let tmp = data_dir.join(JOURNAL_TMP_NAME);
    let dst = journal_path(data_dir);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| OsNetError::io("journal open tmp", e))?;
        file.write_all(bytes)
            .map_err(|e| OsNetError::io("journal write tmp", e))?;
        file.sync_all()
            .map_err(|e| OsNetError::io("journal sync_all", e))?;
    }
    if let Err(e) = fs::rename(&tmp, &dst) {
        let _ = fs::remove_file(&tmp);
        return Err(OsNetError::io("journal rename", e));
    }
    Ok(dst)
}

/// Reads raw bytes from `net_state.journal`, returning `Ok(None)` if the file does not exist.
pub(crate) fn read_file(data_dir: &Path) -> Result<Option<Vec<u8>>, OsNetError> {
    match fs::read(journal_path(data_dir)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(OsNetError::io("journal read", e)),
    }
}

/// Idempotently removes `net_state.journal` if present.
pub(crate) fn remove_file(data_dir: &Path) -> Result<(), OsNetError> {
    match fs::remove_file(journal_path(data_dir)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(OsNetError::io("journal remove", e)),
    }
}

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
    match io::Error::last_os_error().raw_os_error() {
        Some(EPERM) => true,
        Some(ESRCH) => false,
        _ => false,
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn is_pid_alive_os(_pid: u32) -> bool {
    false
}
