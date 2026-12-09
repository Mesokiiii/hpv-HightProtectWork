//! Safe RAII wrapper for Win32 kernel `HANDLE` and process image path query.

use core::fmt;
use core::mem::ManuallyDrop;

#[cfg(windows)]
use super::constants::{ERROR_INSUFFICIENT_BUFFER, PROCESS_QUERY_LIMITED_INFORMATION};
#[cfg(windows)]
use super::kernel32::{CloseHandle, OpenProcess, QueryFullProcessImageNameW};
#[cfg(windows)]
use super::types::{from_wide_null, DWORD, FALSE};
use super::types::{HANDLE, INVALID_HANDLE_VALUE};
use crate::os::win32::Win32Error;

/// Returns `true` if `raw` is neither null nor `INVALID_HANDLE_VALUE`.
#[inline]
pub fn is_valid_handle(raw: HANDLE) -> bool {
    !raw.is_null() && raw != INVALID_HANDLE_VALUE
}

/// Safe RAII owner of a Win32 kernel `HANDLE`; invokes `CloseHandle` on `Drop`.
#[repr(transparent)]
pub struct OwnedHandle(HANDLE);

// SAFETY: Win32 kernel handles are process-global table indices safe to send/share across threads.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    /// Takes ownership of a raw `HANDLE`. Returns `None` if null or `INVALID_HANDLE_VALUE`.
    ///
    /// # Safety
    /// Caller must transfer exclusive ownership of an open, closeable Win32 handle.
    #[inline]
    pub unsafe fn from_raw(raw: HANDLE) -> Option<Self> {
        if is_valid_handle(raw) {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Takes ownership of `raw`, or captures `GetLastError()` if the handle is invalid.
    ///
    /// # Safety
    /// Caller must transfer exclusive ownership of an open, closeable Win32 handle.
    #[inline]
    pub unsafe fn from_raw_or_last_err(raw: HANDLE) -> Result<Self, Win32Error> {
        Self::from_raw(raw).ok_or_else(Win32Error::last_error)
    }

    /// Borrows the underlying raw `HANDLE`.
    #[inline]
    pub const fn as_raw(&self) -> HANDLE {
        self.0
    }

    /// Releases ownership without closing the handle and returns the raw `HANDLE`.
    #[inline]
    pub fn into_raw(self) -> HANDLE {
        let this = ManuallyDrop::new(self);
        this.0
    }
}

impl Drop for OwnedHandle {
    #[inline]
    fn drop(&mut self) {
        if is_valid_handle(self.0) {
            #[cfg(windows)]
            // SAFETY: `OwnedHandle` exclusively owns this valid kernel handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

impl fmt::Debug for OwnedHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OwnedHandle({:p})", self.0)
    }
}

/// Queries the full Win32 executable path of process `pid` using `QueryFullProcessImageNameW`.
#[cfg(windows)]
pub fn query_process_image_path(pid: DWORD) -> Result<String, Win32Error> {
    // SAFETY: Standard Win32 handle acquisition for limited process query.
    let proc_handle = unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        OwnedHandle::from_raw_or_last_err(raw)?
    };
    let mut stack_buf = [0u16; 512];
    let mut len = stack_buf.len() as DWORD;
    // SAFETY: `proc_handle` is valid; `stack_buf` has capacity `len` u16 code units.
    if unsafe { QueryFullProcessImageNameW(proc_handle.as_raw(), 0, stack_buf.as_mut_ptr(), &mut len) }
        != 0
    {
        return Ok(from_wide_null(&stack_buf[..len as usize]));
    }
    let err = Win32Error::last_error();
    if err.code() != ERROR_INSUFFICIENT_BUFFER {
        return Err(err);
    }
    let mut heap_buf = vec![0u16; 32_768];
    let mut cap = heap_buf.len() as DWORD;
    // SAFETY: `heap_buf` is valid for `cap` u16 elements.
    if unsafe { QueryFullProcessImageNameW(proc_handle.as_raw(), 0, heap_buf.as_mut_ptr(), &mut cap) }
        != 0
    {
        Ok(from_wide_null(&heap_buf[..cap as usize]))
    } else {
        Err(Win32Error::last_error())
    }
}
