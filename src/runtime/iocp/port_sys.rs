//! Raw Win32 IOCP FFI shims isolated for clean platform gating.

#[cfg(windows)]
use core::ptr;

use crate::os::win32::ffi::types::{HANDLE, OVERLAPPED, OVERLAPPED_ENTRY};
use crate::os::win32::{OwnedHandle, Win32Error};

#[cfg(windows)]
use crate::os::win32::ffi::constants::WAIT_TIMEOUT;
#[cfg(windows)]
use crate::os::win32::ffi::kernel32::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, GetQueuedCompletionStatusEx,
    PostQueuedCompletionStatus,
};
#[cfg(windows)]
use crate::os::win32::ffi::types::{DWORD, FALSE, INVALID_HANDLE_VALUE, ULONG, ULONG_PTR};

/// Raw single-event dequeue result returned by `GetQueuedCompletionStatus`.
pub(crate) struct RawCompletion {
    pub(crate) bytes: u32,
    pub(crate) key: usize,
    pub(crate) overlapped: *mut OVERLAPPED,
    pub(crate) error: u32,
}

#[cfg(windows)]
pub(crate) fn create_iocp(concurrent_threads: u32) -> Result<OwnedHandle, Win32Error> {
    // SAFETY: Standalone IOCP creation; ownership immediately wrapped in `OwnedHandle`.
    unsafe {
        let raw = CreateIoCompletionPort(
            INVALID_HANDLE_VALUE,
            ptr::null_mut(),
            0,
            concurrent_threads,
        );
        OwnedHandle::from_raw_or_last_err(raw)
    }
}

#[cfg(windows)]
pub(crate) fn associate_iocp(port: HANDLE, file: HANDLE, key: usize) -> Result<(), Win32Error> {
    // SAFETY: `port` is a live IOCP handle; Win32 validates `file` without taking ownership.
    let res = unsafe { CreateIoCompletionPort(file, port, key as ULONG_PTR, 0) };
    if res.is_null() { Err(Win32Error::last_error()) } else { Ok(()) }
}

#[cfg(windows)]
pub(crate) fn post_iocp(
    port: HANDLE,
    bytes: u32,
    key: usize,
    overlapped: *mut OVERLAPPED,
) -> Result<(), Win32Error> {
    // SAFETY: `port` is a live IOCP handle; caller keeps `overlapped` valid until dequeued.
    let ok = unsafe {
        PostQueuedCompletionStatus(port, bytes as DWORD, key as ULONG_PTR, overlapped)
    };
    if ok == 0 { Err(Win32Error::last_error()) } else { Ok(()) }
}

#[cfg(windows)]
pub(crate) fn poll_iocp(port: HANDLE, timeout_ms: u32) -> Result<Option<RawCompletion>, Win32Error> {
    let mut bytes: DWORD = 0;
    let mut key: ULONG_PTR = 0;
    let mut ov: *mut OVERLAPPED = ptr::null_mut();
    // SAFETY: `port` is valid and all out-pointers target initialized stack locals.
    let ok = unsafe {
        GetQueuedCompletionStatus(port, &mut bytes, &mut key, &mut ov, timeout_ms as DWORD)
    };
    if ok != 0 {
        return Ok(Some(RawCompletion { bytes, key, overlapped: ov, error: 0 }));
    }
    let err = Win32Error::last_error();
    if ov.is_null() {
        if err.code() == WAIT_TIMEOUT { Ok(None) } else { Err(err) }
    } else {
        Ok(Some(RawCompletion { bytes, key, overlapped: ov, error: err.code() }))
    }
}

#[cfg(windows)]
pub(crate) fn poll_iocp_batch(
    port: HANDLE,
    timeout_ms: u32,
    entries: &mut [OVERLAPPED_ENTRY],
) -> Result<usize, Win32Error> {
    if entries.is_empty() {
        return Ok(0);
    }
    let mut removed: ULONG = 0;
    // SAFETY: `port` is valid and `entries` has writable space for `entries.len()` elements.
    let ok = unsafe {
        GetQueuedCompletionStatusEx(
            port,
            entries.as_mut_ptr(),
            entries.len().min(ULONG::MAX as usize) as ULONG,
            &mut removed,
            timeout_ms as DWORD,
            FALSE,
        )
    };
    if ok != 0 {
        return Ok((removed as usize).min(entries.len()));
    }
    let err = Win32Error::last_error();
    if err.code() == WAIT_TIMEOUT { Ok(0) } else { Err(err) }
}

#[cfg(not(windows))]
pub(crate) fn create_iocp(_: u32) -> Result<OwnedHandle, Win32Error> { Err(Win32Error::from_code(1)) }
#[cfg(not(windows))]
pub(crate) fn associate_iocp(_: HANDLE, _: HANDLE, _: usize) -> Result<(), Win32Error> { Err(Win32Error::from_code(1)) }
#[cfg(not(windows))]
pub(crate) fn post_iocp(_: HANDLE, _: u32, _: usize, _: *mut OVERLAPPED) -> Result<(), Win32Error> { Err(Win32Error::from_code(1)) }
#[cfg(not(windows))]
pub(crate) fn poll_iocp(_: HANDLE, _: u32) -> Result<Option<RawCompletion>, Win32Error> { Err(Win32Error::from_code(1)) }
#[cfg(not(windows))]
pub(crate) fn poll_iocp_batch(_: HANDLE, _: u32, _: &mut [OVERLAPPED_ENTRY]) -> Result<usize, Win32Error> { Err(Win32Error::from_code(1)) }
