//! Process working-set trimming and priority helpers for ultra-low idle RAM.
//!
//! Uses `kernel32.dll` `SetProcessWorkingSetSizeEx(..., usize::MAX, usize::MAX, 0)`
//! to flush idle physical RAM pages back to the OS without `psapi.dll` or GUI DLLs.

#[cfg(windows)]
use crate::os::win32::ffi::types::{BOOL, DWORD, HANDLE};

#[cfg(windows)]
const BELOW_NORMAL_PRIORITY_CLASS: DWORD = 0x0000_4000;
#[cfg(windows)]
const NORMAL_PRIORITY_CLASS: DWORD = 0x0000_0020;

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> HANDLE;
    fn SetProcessWorkingSetSizeEx(
        process: HANDLE,
        min_bytes: usize,
        max_bytes: usize,
        flags: DWORD,
    ) -> BOOL;
    fn SetPriorityClass(process: HANDLE, priority_class: DWORD) -> BOOL;
}

/// Trims idle physical RAM pages from the current process working set back to the OS.
///
/// Calls `SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0)`
/// on Windows. Returns `true` on success (portable no-op returning `true` on non-Windows).
#[inline]
pub fn trim_working_set() -> bool {
    #[cfg(windows)]
    {
        // SAFETY: `GetCurrentProcess` returns the valid current-process pseudo-handle;
        // `(usize::MAX, usize::MAX, 0)` empties the process working set.
        unsafe { SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0) != 0 }
    }
    #[cfg(target_os = "linux")]
    {
        crate::os::linux::memory::trim_linux_memory().is_ok()
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    { true }
}

/// Lowers scheduling priority to `BELOW_NORMAL_PRIORITY_CLASS` (Linux nice `10`).
#[inline]
pub fn set_below_normal_priority() -> bool {
    #[cfg(windows)]
    {
        // SAFETY: `GetCurrentProcess` is always valid for `SetPriorityClass`.
        unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) != 0 }
    }
    #[cfg(target_os = "linux")]
    {
        crate::os::linux::memory::set_linux_below_normal_priority().is_ok()
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    { true }
}

/// Restores scheduling priority to `NORMAL_PRIORITY_CLASS` (Linux nice `0` if permitted).
#[inline]
pub fn set_normal_priority() -> bool {
    #[cfg(windows)]
    {
        // SAFETY: `GetCurrentProcess` is always valid for `SetPriorityClass`.
        unsafe { SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS) != 0 }
    }
    #[cfg(target_os = "linux")]
    {
        use crate::os::linux::errno::{EACCES, EPERM};
        match crate::os::linux::memory::set_linux_normal_priority() {
            Ok(()) => true,
            Err(e) if e.code() == EACCES || e.code() == EPERM => true,
            Err(_) => false,
        }
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    { true }
}

#[cfg(test)]
mod tests {
    use super::{set_below_normal_priority, set_normal_priority, trim_working_set};

    #[test]
    fn test_trim_working_set_succeeds() {
        assert!(trim_working_set(), "initial working-set trim must succeed");
        let mut scratch = vec![0xA5u8; 256 * 1024];
        scratch[0] = 0x5A;
        scratch[256 * 1024 - 1] = 0x5A;
        drop(scratch);
        assert!(trim_working_set(), "post-drop working-set trim must succeed");
    }

    #[test]
    fn test_below_normal_priority_roundtrip() {
        assert!(set_below_normal_priority(), "below-normal priority must succeed");
        assert!(set_normal_priority(), "normal priority restore must succeed");
    }
}
