//! RAII RAM-locked secret buffer backed by dedicated page-aligned OS regions.

use core::fmt;
use core::ptr::NonNull;
use core::slice;

use super::region::{alloc_region, free_region, lock_region, unlock_region};
pub use super::zeroize::secure_zeroize;
use crate::os::win32::entropy::fill_random;
use crate::os::win32::ffi::constants::ERROR_INVALID_PARAMETER;
use crate::os::win32::Win32Error;

/// Dedicated page-aligned secret container locked into physical RAM (`VirtualLock` / `mlock`).
///
/// Each instance owns its own `VirtualAlloc` (Windows) or `mmap` (Linux, `MADV_DONTDUMP`)
/// page region so dropping one secret never unlocks or unprotects an unrelated secret.
pub struct LockedSecret<const N: usize> {
    ptr: NonNull<u8>,
    alloc_len: usize,
    locked: bool,
}

// SAFETY: `LockedSecret<N>` uniquely owns its private OS memory region of `N` plain bytes.
unsafe impl<const N: usize> Send for LockedSecret<N> {}
unsafe impl<const N: usize> Sync for LockedSecret<N> {}

impl<const N: usize> LockedSecret<N> {
    /// Allocates a zeroed, dedicated page-aligned buffer and locks its pages in RAM.
    pub fn try_zeroed() -> Result<Self, Win32Error> {
        let (ptr, alloc_len) = alloc_region(N)?;
        match lock_region(ptr, alloc_len) {
            Ok(locked) => Ok(Self { ptr, alloc_len, locked }),
            Err(err) => {
                free_region(ptr, alloc_len);
                Err(err)
            }
        }
    }

    /// Locks a dedicated OS page region in RAM, copies `src` into it, and zeroizes stack `src`.
    pub fn try_new(mut src: [u8; N]) -> Result<Self, Win32Error> {
        let res = Self::try_zeroed();
        match res {
            Ok(mut secret) => {
                secret.as_mut_bytes().copy_from_slice(&src);
                secure_zeroize(&mut src);
                Ok(secret)
            }
            Err(err) => {
                secure_zeroize(&mut src);
                Err(err)
            }
        }
    }

    /// Best-effort RAM-locking constructor; copies `src` and zeroizes the stack source.
    pub fn new(mut src: [u8; N]) -> Self {
        let (ptr, alloc_len) = match alloc_region(N) {
            Ok(region) => region,
            Err(err) => {
                secure_zeroize(&mut src);
                panic!("LockedSecret OS page allocation failed: {err}");
            }
        };
        let locked = lock_region(ptr, alloc_len).unwrap_or(false);
        let mut secret = Self { ptr, alloc_len, locked };
        secret.as_mut_bytes().copy_from_slice(&src);
        secure_zeroize(&mut src);
        secret
    }

    /// Allocates a locked secret buffer and populates it directly from the OS CSPRNG.
    pub fn try_random() -> Result<Self, Win32Error> {
        let mut secret = Self::try_zeroed()?;
        fill_random(secret.as_mut_bytes())?;
        Ok(secret)
    }

    /// Copies a slice of exact length `N` into a newly locked secret buffer.
    pub fn try_from_slice(src: &[u8]) -> Result<Self, Win32Error> {
        if src.len() != N {
            return Err(Win32Error::from_code(ERROR_INVALID_PARAMETER));
        }
        let mut secret = Self::try_zeroed()?;
        secret.as_mut_bytes().copy_from_slice(src);
        Ok(secret)
    }

    /// Returns `true` if `VirtualLock`/`mlock` succeeded and pages are pinned in RAM.
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Returns the dedicated OS region length in bytes (0 when `N == 0`).
    #[inline]
    pub const fn region_len(&self) -> usize {
        self.alloc_len
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; N] {
        // SAFETY: `self.ptr` is valid for `N` initialized bytes (or dangling for `N == 0`).
        unsafe { &*(self.ptr.as_ptr().cast::<[u8; N]>()) }
    }

    #[inline]
    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        // SAFETY: `self.ptr` is uniquely owned and valid for `N` initialized bytes.
        unsafe { &mut *(self.ptr.as_ptr().cast::<[u8; N]>()) }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` is valid for `N` initialized bytes (or dangling for `N == 0`).
        unsafe { slice::from_raw_parts(self.ptr.as_ptr(), N) }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` is uniquely owned and valid for `N` initialized bytes.
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), N) }
    }
}

impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        if N > 0 {
            secure_zeroize(self.as_mut_slice());
        }
        if self.locked && self.alloc_len > 0 {
            unlock_region(self.ptr, self.alloc_len);
            self.locked = false;
        }
        if self.alloc_len > 0 {
            free_region(self.ptr, self.alloc_len);
            self.alloc_len = 0;
        }
    }
}

impl<const N: usize> fmt::Debug for LockedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedSecret([redacted; {}], locked={})", N, self.locked)
    }
}
