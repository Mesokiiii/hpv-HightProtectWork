//! RAII Linux file descriptor (`OwnedFd`) with `CLOEXEC` dup, non-blocking toggle, and `EINTR` I/O.

use core::fmt;
use core::mem::ManuallyDrop;

#[cfg(not(target_os = "linux"))]
use super::errno::ENOSYS;
use super::errno::{last_errno, LinuxError, EINVAL};

pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const F_DUPFD_CLOEXEC: i32 = 1030;
pub const O_NONBLOCK: i32 = 0o4000;

#[cfg(target_os = "linux")]
const MAX_RW_CHUNK: usize = 0x7fff_f000;

#[cfg(target_os = "linux")]
mod ffi {
    use core::ffi::c_void;
    extern "C" {
        pub fn close(fd: i32) -> i32;
        pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    }
}

/// Exclusive RAII owner of a Linux file descriptor; calls `close(2)` on `Drop`.
#[repr(transparent)]
pub struct OwnedFd {
    raw: i32,
}

impl OwnedFd {
    /// Takes ownership of a non-negative fd (`Err(EINVAL)` if `< 0`).
    /// # Safety
    /// Caller must transfer exclusive ownership of an open, closeable Linux fd.
    #[inline]
    pub unsafe fn from_raw(fd: i32) -> Result<Self, LinuxError> {
        if fd >= 0 { Ok(Self { raw: fd }) } else { Err(LinuxError(EINVAL)) }
    }

    /// Takes ownership of `fd`, or captures `last_errno()` if `fd < 0`.
    /// # Safety
    /// Caller must transfer exclusive ownership of an open, closeable Linux fd.
    #[inline]
    pub unsafe fn from_raw_or_last_err(fd: i32) -> Result<Self, LinuxError> {
        if fd >= 0 { return Ok(Self { raw: fd }); }
        let err = last_errno();
        Err(if err.is_ok() { LinuxError(EINVAL) } else { err })
    }

    #[inline]
    pub const fn raw(&self) -> i32 { self.raw }

    #[inline]
    pub fn into_raw(self) -> i32 { ManuallyDrop::new(self).raw }

    /// Duplicates the descriptor via `fcntl(F_DUPFD_CLOEXEC)`.
    pub fn try_clone(&self) -> Result<Self, LinuxError> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `self.raw` is open; `0usize` satisfies musl `va_arg(unsigned long)`.
            let dup = unsafe { ffi::fcntl(self.raw, F_DUPFD_CLOEXEC, 0usize) };
            if dup >= 0 { Ok(Self { raw: dup }) } else { Err(last_errno()) }
        }
        #[cfg(not(target_os = "linux"))]
        { Err(LinuxError(ENOSYS)) }
    }

    /// Toggles `O_NONBLOCK` via `fcntl(F_GETFL/F_SETFL)`.
    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), LinuxError> {
        #[cfg(target_os = "linux")]
        {
            let flags = unsafe { ffi::fcntl(self.raw, F_GETFL, 0usize) };
            if flags < 0 { return Err(last_errno()); }
            let next = if nonblocking { flags | O_NONBLOCK } else { flags & !O_NONBLOCK };
            if next == flags { return Ok(()); }
            if unsafe { ffi::fcntl(self.raw, F_SETFL, next as usize) } < 0 {
                Err(last_errno())
            } else { Ok(()) }
        }
        #[cfg(not(target_os = "linux"))]
        { let _ = nonblocking; Err(LinuxError(ENOSYS)) }
    }

    /// Reads up to `buf.len()` bytes via `read(2)`, retrying automatically on `EINTR`.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, LinuxError> {
        if buf.is_empty() { return Ok(0); }
        #[cfg(target_os = "linux")]
        {
            let count = buf.len().min(MAX_RW_CHUNK);
            loop {
                let n = unsafe { ffi::read(self.raw, buf.as_mut_ptr().cast(), count) };
                if n >= 0 { return Ok(n as usize); }
                let err = last_errno();
                if !err.is_eintr() { return Err(err); }
            }
        }
        #[cfg(not(target_os = "linux"))]
        { Err(LinuxError(ENOSYS)) }
    }

    /// Writes up to `buf.len()` bytes via `write(2)`, retrying automatically on `EINTR`.
    pub fn write(&self, buf: &[u8]) -> Result<usize, LinuxError> {
        if buf.is_empty() { return Ok(0); }
        #[cfg(target_os = "linux")]
        {
            let count = buf.len().min(MAX_RW_CHUNK);
            loop {
                let n = unsafe { ffi::write(self.raw, buf.as_ptr().cast(), count) };
                if n >= 0 { return Ok(n as usize); }
                let err = last_errno();
                if !err.is_eintr() { return Err(err); }
            }
        }
        #[cfg(not(target_os = "linux"))]
        { Err(LinuxError(ENOSYS)) }
    }
}

impl Drop for OwnedFd {
    #[inline]
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if self.raw >= 0 {
            // SAFETY: Exclusive ownership; per Linux `close(2)`, never retry on `EINTR`.
            unsafe { let _ = ffi::close(self.raw); }
            self.raw = -1;
        }
    }
}

impl fmt::Debug for OwnedFd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OwnedFd({})", self.raw)
    }
}
