//! Dedicated page-aligned OS memory region dispatcher for `LockedSecret`.

use core::ptr::NonNull;

use crate::os::win32::Win32Error;

#[cfg(windows)]
use super::region_win as imp;

#[cfg(target_os = "linux")]
mod imp {
    use core::ptr::NonNull;

    use crate::os::linux::memory::{lock_secret_pages, unlock_secret_pages};
    use crate::os::linux::memory_mmap::{alloc_secret_region, free_secret_region};
    use crate::os::win32::Win32Error;

    pub(super) fn alloc(len: usize) -> Result<(NonNull<u8>, usize), Win32Error> {
        let (raw, mapped_len) = alloc_secret_region(len)
            .map_err(|e| Win32Error::from_code(e.code() as u32))?;
        let ptr = NonNull::new(raw).unwrap_or_else(NonNull::dangling);
        Ok((ptr, mapped_len))
    }

    pub(super) fn lock(ptr: NonNull<u8>, alloc_len: usize) -> Result<bool, Win32Error> {
        if alloc_len == 0 {
            return Ok(false);
        }
        lock_secret_pages(ptr.as_ptr(), alloc_len)
            .map(|()| true)
            .map_err(|e| Win32Error::from_code(e.code() as u32))
    }

    pub(super) fn unlock(ptr: NonNull<u8>, alloc_len: usize) {
        if alloc_len > 0 {
            let _ = unlock_secret_pages(ptr.as_ptr(), alloc_len);
        }
    }

    pub(super) fn free(ptr: NonNull<u8>, alloc_len: usize) {
        if alloc_len > 0 {
            let _ = free_secret_region(ptr.as_ptr(), alloc_len);
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use core::ptr::NonNull;
    use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};

    use crate::os::win32::Win32Error;

    pub(super) fn alloc(len: usize) -> Result<(NonNull<u8>, usize), Win32Error> {
        if len == 0 {
            return Ok((NonNull::dangling(), 0));
        }
        let layout = Layout::from_size_align(len, 64).expect("valid secret layout");
        // SAFETY: `len > 0`.
        let raw = unsafe { alloc_zeroed(layout) };
        match NonNull::new(raw) {
            Some(ptr) => Ok((ptr, len)),
            None => handle_alloc_error(layout),
        }
    }

    pub(super) fn lock(_ptr: NonNull<u8>, _alloc_len: usize) -> Result<bool, Win32Error> {
        Ok(false)
    }

    pub(super) fn unlock(_ptr: NonNull<u8>, _alloc_len: usize) {}

    pub(super) fn free(ptr: NonNull<u8>, alloc_len: usize) {
        if alloc_len > 0 {
            let layout = Layout::from_size_align(alloc_len, 64).expect("valid secret layout");
            // SAFETY: Matches `alloc_zeroed` with identical `layout`.
            unsafe { dealloc(ptr.as_ptr(), layout) };
        }
    }
}

#[inline]
pub(crate) fn alloc_region(len: usize) -> Result<(NonNull<u8>, usize), Win32Error> {
    imp::alloc(len)
}

#[inline]
pub(crate) fn lock_region(ptr: NonNull<u8>, alloc_len: usize) -> Result<bool, Win32Error> {
    imp::lock(ptr, alloc_len)
}

#[inline]
pub(crate) fn unlock_region(ptr: NonNull<u8>, alloc_len: usize) {
    imp::unlock(ptr, alloc_len);
}

#[inline]
pub(crate) fn free_region(ptr: NonNull<u8>, alloc_len: usize) {
    imp::free(ptr, alloc_len);
}
