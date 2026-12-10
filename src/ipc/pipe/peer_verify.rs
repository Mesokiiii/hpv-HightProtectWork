//! Connecting peer PID and kernel full executable image path verification.
//!
//! Uses `GetNamedPipeClientProcessId` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`
//! + `QueryFullProcessImageNameW` from `crate::os::win32::ffi::kernel32`.

pub use super::path_policy::{normalize_win_path, AllowedPeerPolicy, PeerInfo};

#[cfg(windows)]
use crate::ipc::IpcError;
#[cfg(windows)]
use crate::os::win32::ffi::constants::{
    ERROR_INSUFFICIENT_BUFFER, PROCESS_QUERY_LIMITED_INFORMATION,
};
#[cfg(windows)]
use crate::os::win32::ffi::kernel32::{
    GetNamedPipeClientProcessId, OpenProcess, OwnedHandle, QueryFullProcessImageNameW,
};
#[cfg(windows)]
use crate::os::win32::ffi::types::{from_wide_null, DWORD, FALSE, HANDLE, ULONG};
#[cfg(windows)]
use crate::os::win32::Win32Error;

/// Queries the full Win32 executable image path for `pid` using
/// `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` and `QueryFullProcessImageNameW`.
#[cfg(windows)]
pub fn query_pid_executable_path(pid: u32) -> Result<String, IpcError> {
    // SAFETY: Standard Win32 limited process query; handle closed on `OwnedHandle::drop`.
    let proc_handle = unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        OwnedHandle::from_raw_or_last_err(raw).map_err(|e| IpcError::OsError {
            func: "OpenProcess",
            code: e.code(),
        })?
    };

    let mut stack_buf = [0u16; 512];
    let mut len = stack_buf.len() as DWORD;
    // SAFETY: `proc_handle` is valid and `stack_buf` holds `len` UTF-16 code units.
    if unsafe { QueryFullProcessImageNameW(proc_handle.as_raw(), 0, stack_buf.as_mut_ptr(), &mut len) }
        != 0
    {
        return Ok(from_wide_null(&stack_buf[..len as usize]));
    }
    let err = Win32Error::last_error();
    if err.code() != ERROR_INSUFFICIENT_BUFFER {
        return Err(IpcError::OsError {
            func: "QueryFullProcessImageNameW",
            code: err.code(),
        });
    }

    let mut heap_buf = vec![0u16; 32_768];
    let mut cap = heap_buf.len() as DWORD;
    // SAFETY: `heap_buf` holds `cap` UTF-16 code units.
    if unsafe { QueryFullProcessImageNameW(proc_handle.as_raw(), 0, heap_buf.as_mut_ptr(), &mut cap) }
        != 0
    {
        Ok(from_wide_null(&heap_buf[..cap as usize]))
    } else {
        Err(IpcError::OsError {
            func: "QueryFullProcessImageNameW",
            code: Win32Error::last_error().code(),
        })
    }
}

/// Queries `pid`'s executable image path and verifies it against `policy`.
#[cfg(windows)]
pub fn verify_pid_peer(pid: u32, policy: &AllowedPeerPolicy) -> Result<PeerInfo, IpcError> {
    let exe_path = query_pid_executable_path(pid)?;
    policy.verify_path(&exe_path)?;
    Ok(PeerInfo { pid, exe_path })
}

/// Retrieves the connecting client's PID via `GetNamedPipeClientProcessId` and
/// verifies its full executable path against `policy`.
///
/// # Safety
/// `pipe` must be a valid connected Win32 named-pipe server `HANDLE`.
#[cfg(windows)]
pub unsafe fn verify_pipe_client(pipe: HANDLE, policy: &AllowedPeerPolicy) -> Result<PeerInfo, IpcError> {
    let mut pid: ULONG = 0;
    // SAFETY: `pipe` is a connected server pipe handle and `&mut pid` is valid.
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
        return Err(IpcError::OsError {
            func: "GetNamedPipeClientProcessId",
            code: Win32Error::last_error().code(),
        });
    }
    verify_pid_peer(pid, policy)
}
