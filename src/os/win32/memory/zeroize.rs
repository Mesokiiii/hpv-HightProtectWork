//! Volatile compiler-barrier zeroization and Win32 `VirtualLock`/`VirtualUnlock` helpers.

use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::os::win32::Win32Error;

/// Volatile zeroization resistant to dead-store elimination even under LTO.
#[inline(never)]
pub fn secure_zeroize(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, unique mutable reference.
        unsafe { ptr::write_volatile(byte, 0u8) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
pub(crate) fn lock_pages(ptr: *mut u8, len: usize) -> Result<bool, Win32Error> {
    if len == 0 {
        return Ok(false);
    }
    #[cfg(windows)]
    {
        use crate::os::win32::ffi::kernel32::VirtualLock;
        // SAFETY: `ptr` points to a valid heap allocation of `len` bytes.
        let ok = unsafe { VirtualLock(ptr.cast(), len) };
        if ok != 0 {
            Ok(true)
        } else {
            Err(Win32Error::last_error())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = ptr;
        Ok(false)
    }
}

#[inline]
pub(crate) fn unlock_pages(ptr: *mut u8, len: usize) {
    #[cfg(windows)]
    {
        use crate::os::win32::ffi::kernel32::VirtualUnlock;
        // SAFETY: Matches a prior successful `VirtualLock(ptr, len)`.
        unsafe {
            let _ = VirtualUnlock(ptr.cast(), len);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (ptr, len);
    }
}
