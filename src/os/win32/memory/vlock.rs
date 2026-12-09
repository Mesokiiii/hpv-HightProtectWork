//! RAII RAM-locked secret buffer (`VirtualLock` + volatile zeroize + `VirtualUnlock`).

use core::fmt;

pub use super::zeroize::secure_zeroize;
#[cfg(not(target_os = "linux"))]
use super::zeroize::{lock_pages, unlock_pages};
use crate::os::win32::entropy::fill_random;
use crate::os::win32::ffi::constants::ERROR_INVALID_PARAMETER;
use crate::os::win32::Win32Error;

#[repr(C, align(64))]
struct AlignedSecret<const N: usize>([u8; N]);

#[inline]
fn lock_secret_buf(ptr: *mut u8, len: usize) -> Result<bool, Win32Error> {
    if len == 0 {
        return Ok(false);
    }
    #[cfg(target_os = "linux")]
    {
        crate::os::linux::memory::lock_secret_pages(ptr, len)
            .map(|()| true)
            .map_err(|e| Win32Error::from_code(e.code() as u32))
    }
    #[cfg(not(target_os = "linux"))]
    {
        lock_pages(ptr, len)
    }
}

#[inline]
fn unlock_secret_buf(ptr: *mut u8, len: usize) {
    #[cfg(target_os = "linux")]
    {
        let _ = crate::os::linux::memory::unlock_secret_pages(ptr, len);
    }
    #[cfg(not(target_os = "linux"))]
    {
        unlock_pages(ptr, len);
    }
}

/// Heap-pinned, cache-line-aligned secret container locked into physical RAM via `VirtualLock`.
///
/// Boxing guarantees a stable virtual address across Rust moves so `VirtualLock` and
/// `VirtualUnlock` always target the exact same pages.
pub struct LockedSecret<const N: usize> {
    inner: Box<AlignedSecret<N>>,
    locked: bool,
}

impl<const N: usize> LockedSecret<N> {
    /// Allocates a zeroed, cache-aligned secret buffer and locks its pages in RAM.
    pub fn try_zeroed() -> Result<Self, Win32Error> {
        let mut inner = Box::new(AlignedSecret([0u8; N]));
        let locked = lock_secret_buf(inner.0.as_mut_ptr(), N)?;
        Ok(Self { inner, locked })
    }

    /// Locks a heap buffer in RAM, copies `src` into it, and always zeroizes stack `src`.
    pub fn try_new(mut src: [u8; N]) -> Result<Self, Win32Error> {
        let res = Self::try_zeroed();
        match res {
            Ok(mut secret) => {
                secret.inner.0.copy_from_slice(&src);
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
        let mut inner = Box::new(AlignedSecret([0u8; N]));
        let locked = lock_secret_buf(inner.0.as_mut_ptr(), N).unwrap_or(false);
        inner.0.copy_from_slice(&src);
        secure_zeroize(&mut src);
        Self { inner, locked }
    }

    /// Allocates a locked secret buffer and populates it directly from the OS CSPRNG.
    pub fn try_random() -> Result<Self, Win32Error> {
        let mut secret = Self::try_zeroed()?;
        fill_random(&mut secret.inner.0)?;
        Ok(secret)
    }

    /// Copies a slice of exact length `N` into a newly locked secret buffer.
    pub fn try_from_slice(src: &[u8]) -> Result<Self, Win32Error> {
        if src.len() != N {
            return Err(Win32Error::from_code(ERROR_INVALID_PARAMETER));
        }
        let mut secret = Self::try_zeroed()?;
        secret.inner.0.copy_from_slice(src);
        Ok(secret)
    }

    /// Returns `true` if `VirtualLock` succeeded and pages are currently pinned in RAM.
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.inner.0
    }

    #[inline]
    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        &mut self.inner.0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.inner.0
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.inner.0
    }
}

impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        secure_zeroize(&mut self.inner.0);
        if self.locked && N > 0 {
            unlock_secret_buf(self.inner.0.as_mut_ptr(), N);
            self.locked = false;
        }
    }
}

impl<const N: usize> fmt::Debug for LockedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedSecret([redacted; {}], locked={})", N, self.locked)
    }
}
