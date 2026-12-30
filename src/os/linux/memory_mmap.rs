//! Dedicated page-aligned anonymous `mmap`/`munmap` regions for Linux secret storage.

#[cfg(target_os = "linux")]
use core::ffi::c_void;
#[cfg(target_os = "linux")]
use core::ptr;

#[cfg(target_os = "linux")]
use super::errno::last_errno;
use super::errno::{LinuxError, EINVAL, ENOSYS};
#[cfg(target_os = "linux")]
use super::memory::{page_align_range, page_size, MADV_DONTDUMP};

#[cfg(target_os = "linux")]
const PROT_READ: i32 = 0x1;
#[cfg(target_os = "linux")]
const PROT_WRITE: i32 = 0x2;
#[cfg(target_os = "linux")]
const MAP_PRIVATE: i32 = 0x02;
#[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
const MAP_ANONYMOUS: i32 = 0x0800;
#[cfg(all(target_os = "linux", not(any(target_arch = "mips", target_arch = "mips64"))))]
const MAP_ANONYMOUS: i32 = 0x20;
#[cfg(target_os = "linux")]
const MAP_FAILED: *mut c_void = (-1isize) as *mut c_void;

#[cfg(target_os = "linux")]
mod ffi {
    use core::ffi::c_void;
    extern "C" {
        pub fn mmap(
            addr: *mut c_void,
            length: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: isize,
        ) -> *mut c_void;
        pub fn munmap(addr: *mut c_void, length: usize) -> i32;
        pub fn madvise(addr: *mut c_void, len: usize, advice: i32) -> i32;
    }
}

/// Allocates a dedicated zeroed, page-aligned anonymous mapping of at least `len` bytes.
///
/// Marks the mapping `MADV_DONTDUMP` so no secret shares a page with unrelated heap objects
/// or leaks into core dumps. Returns `(ptr, mapped_len)`.
pub fn alloc_secret_region(len: usize) -> Result<(*mut u8, usize), LinuxError> {
    if len == 0 {
        return Ok((ptr_dangling(), 0));
    }
    #[cfg(target_os = "linux")]
    {
        let (_, mapped_len) = page_align_range(0, len, page_size());
        if mapped_len == 0 {
            return Err(LinuxError(EINVAL));
        }
        // SAFETY: Anonymous private mapping with fd = -1 and offset = 0.
        let raw = unsafe {
            ffi::mmap(
                ptr::null_mut(),
                mapped_len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw.is_null() || raw == MAP_FAILED {
            return Err(last_errno());
        }
        // Best-effort defense-in-depth; EINVAL/ENOSYS ignored on older kernels.
        // SAFETY: `[raw, raw + mapped_len)` is a freshly mapped anonymous region.
        let rc = unsafe { ffi::madvise(raw, mapped_len, MADV_DONTDUMP) };
        if rc != 0 {
            let err = last_errno();
            if err.code() != EINVAL && err.code() != ENOSYS {
                unsafe { let _ = ffi::munmap(raw, mapped_len); }
                return Err(err);
            }
        }
        Ok((raw.cast::<u8>(), mapped_len))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(LinuxError(ENOSYS))
    }
}

/// Unmaps a region previously returned by [`alloc_secret_region`].
pub fn free_secret_region(ptr: *mut u8, mapped_len: usize) -> Result<(), LinuxError> {
    if mapped_len == 0 {
        return Ok(());
    }
    if ptr.is_null() {
        return Err(LinuxError(EINVAL));
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: Caller passes the exact `(ptr, mapped_len)` returned by `alloc_secret_region`.
        if unsafe { ffi::munmap(ptr.cast::<c_void>(), mapped_len) } == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ptr, mapped_len);
        Err(LinuxError(ENOSYS))
    }
}

#[inline]
const fn ptr_dangling() -> *mut u8 {
    core::ptr::NonNull::dangling().as_ptr()
}
