//! Linux RAM-pinning (`mlock` + `MADV_DONTDUMP`), dump hardening (`prctl`), and process priority.

#[cfg(target_os = "linux")]
use core::ffi::c_void;
#[cfg(target_os = "linux")]
use core::sync::atomic::{AtomicUsize, Ordering};

use super::errno::{LinuxError, EINVAL, ENOSYS};
#[cfg(target_os = "linux")]
use super::errno::last_errno;

pub const DEFAULT_PAGE_SIZE: usize = 4096;
pub const MADV_DONTDUMP: i32 = 16;
pub const PR_SET_DUMPABLE: i32 = 4;
pub const PRIO_PROCESS: i32 = 0;
pub const BELOW_NORMAL_NICE: i32 = 10;
pub const NORMAL_NICE: i32 = 0;

#[cfg(target_os = "linux")]
const SC_PAGESIZE: i32 = 30;
#[cfg(target_os = "linux")]
static CACHED_PAGE_SIZE: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_os = "linux")]
mod ffi {
    use core::ffi::c_void;
    extern "C" {
        pub fn mlock(addr: *const c_void, len: usize) -> i32;
        pub fn munlock(addr: *const c_void, len: usize) -> i32;
        pub fn madvise(addr: *mut c_void, len: usize, advice: i32) -> i32;
        pub fn prctl(option: i32, ...) -> i32;
        pub fn setpriority(which: i32, who: u32, prio: i32) -> i32;
        pub fn sysconf(name: i32) -> isize;
    }
}

/// Returns the host page size in bytes (cached via `sysconf(_SC_PAGESIZE)` on Linux).
#[inline]
pub fn page_size() -> usize {
    #[cfg(target_os = "linux")]
    {
        let cached = CACHED_PAGE_SIZE.load(Ordering::Relaxed);
        if cached != 0 { return cached; }
        let raw = unsafe { ffi::sysconf(SC_PAGESIZE) };
        let resolved = if raw > 0 { raw as usize } else { DEFAULT_PAGE_SIZE };
        CACHED_PAGE_SIZE.store(resolved, Ordering::Relaxed);
        resolved
    }
    #[cfg(not(target_os = "linux"))]
    { DEFAULT_PAGE_SIZE }
}

/// Expands `[addr, addr + len)` outward to page-aligned `(aligned_start, aligned_len)`.
#[inline]
pub fn page_align_range(addr: usize, len: usize, page_size: usize) -> (usize, usize) {
    if len == 0 { return (addr, 0); }
    let ps = if page_size == 0 { DEFAULT_PAGE_SIZE } else { page_size };
    let start = if ps.is_power_of_two() { addr & !(ps - 1) } else { (addr / ps) * ps };
    let end = addr.saturating_add(len);
    let rem = if ps.is_power_of_two() { end & (ps - 1) } else { end % ps };
    let aligned_end = if rem == 0 { end } else { end.saturating_add(ps - rem) };
    (start, aligned_end.saturating_sub(start))
}

/// Pins `[ptr, ptr + len)` into RAM via `mlock(2)` and marks pages `MADV_DONTDUMP`.
pub fn lock_secret_pages(ptr: *mut u8, len: usize) -> Result<(), LinuxError> {
    if len == 0 { return Ok(()); }
    if ptr.is_null() { return Err(LinuxError(EINVAL)); }
    #[cfg(target_os = "linux")]
    {
        let (aligned, aligned_len) = page_align_range(ptr as usize, len, page_size());
        if unsafe { ffi::mlock(aligned as *const c_void, aligned_len) } != 0 {
            return Err(last_errno());
        }
        if unsafe { ffi::madvise(aligned as *mut c_void, aligned_len, MADV_DONTDUMP) } != 0 {
            let err = last_errno();
            if err.code() != EINVAL && err.code() != ENOSYS {
                unsafe { let _ = ffi::munlock(aligned as *const c_void, aligned_len); }
                return Err(err);
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    { Err(LinuxError(ENOSYS)) }
}

/// Unlocks pages previously pinned with `lock_secret_pages` via `munlock(2)`.
pub fn unlock_secret_pages(ptr: *mut u8, len: usize) -> Result<(), LinuxError> {
    if len == 0 { return Ok(()); }
    if ptr.is_null() { return Err(LinuxError(EINVAL)); }
    #[cfg(target_os = "linux")]
    {
        let (aligned, aligned_len) = page_align_range(ptr as usize, len, page_size());
        if unsafe { ffi::munlock(aligned as *const c_void, aligned_len) } == 0 {
            Ok(())
        } else { Err(last_errno()) }
    }
    #[cfg(not(target_os = "linux"))]
    { Err(LinuxError(ENOSYS)) }
}

/// Disables core dumps and unprivileged `ptrace` via `prctl(PR_SET_DUMPABLE, 0)`.
pub fn disable_core_dumps() -> Result<(), LinuxError> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: 4 `unsigned long` varargs match musl `prctl` ABI.
        if unsafe { ffi::prctl(PR_SET_DUMPABLE, 0usize, 0usize, 0usize, 0usize) } == 0 {
            Ok(())
        } else { Err(last_errno()) }
    }
    #[cfg(not(target_os = "linux"))]
    { Err(LinuxError(ENOSYS)) }
}

/// Yields gently so the kernel reclaims freed pages (musl-safe; avoids glibc `malloc_trim`).
#[inline]
pub fn trim_linux_memory() -> Result<(), LinuxError> {
    #[cfg(target_os = "linux")]
    { std::thread::yield_now(); Ok(()) }
    #[cfg(not(target_os = "linux"))]
    { Err(LinuxError(ENOSYS)) }
}

/// Lowers scheduling priority to nice `10` via `setpriority(PRIO_PROCESS, 0, 10)`.
#[inline]
pub fn set_linux_below_normal_priority() -> Result<(), LinuxError> {
    set_process_nice(BELOW_NORMAL_NICE)
}

/// Restores scheduling priority to nice `0` (requires `CAP_SYS_NICE` if previously lowered).
#[inline]
pub fn set_linux_normal_priority() -> Result<(), LinuxError> {
    set_process_nice(NORMAL_NICE)
}

fn set_process_nice(nice: i32) -> Result<(), LinuxError> {
    #[cfg(target_os = "linux")]
    {
        if unsafe { ffi::setpriority(PRIO_PROCESS, 0, nice) } == 0 {
            Ok(())
        } else { Err(last_errno()) }
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = nice; Err(LinuxError(ENOSYS)) }
}
