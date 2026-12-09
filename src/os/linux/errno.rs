//! Linux `errno` error wrapper, ABI constants, and `std::io::Error` conversions.

use core::fmt;

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const EBADF: i32 = 9;
pub const EAGAIN: i32 = 11;
pub const EWOULDBLOCK: i32 = EAGAIN;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EFAULT: i32 = 14;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const EINVAL: i32 = 22;
pub const EPIPE: i32 = 32;
pub const ENOSYS: i32 = 38;
pub const EOPNOTSUPP: i32 = 95;
pub const EADDRINUSE: i32 = 98;

/// Raw Linux `errno` code (`#[repr(transparent)]` over `i32`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct LinuxError(pub i32);

/// Captures the calling thread's last Linux `errno` value.
#[inline]
pub fn last_errno() -> LinuxError {
    #[cfg(target_os = "linux")]
    {
        LinuxError(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
    #[cfg(not(target_os = "linux"))]
    {
        LinuxError(0)
    }
}

impl LinuxError {
    /// Success (`errno == 0`).
    pub const SUCCESS: Self = Self(0);

    #[inline]
    pub const fn from_code(code: i32) -> Self {
        Self(code)
    }

    #[inline]
    pub fn last() -> Self {
        last_errno()
    }

    #[inline]
    pub const fn code(self) -> i32 {
        self.0
    }

    #[inline]
    pub const fn is_ok(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn is_eintr(self) -> bool {
        self.0 == EINTR
    }

    #[inline]
    pub const fn is_eagain(self) -> bool {
        self.0 == EAGAIN
    }

    /// Extracts an `errno` code from a `std::io::Error`, defaulting to `EINVAL`.
    #[inline]
    pub fn from_io_error(err: &std::io::Error) -> Self {
        Self(err.raw_os_error().unwrap_or(EINVAL))
    }

    /// Converts this `LinuxError` into a standard `std::io::Error`.
    #[inline]
    pub fn to_io_error(self) -> std::io::Error {
        std::io::Error::from_raw_os_error(self.0)
    }

    /// Returns a POSIX mnemonic for common Linux `errno` values.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self.0 {
            0 => "OK",
            EPERM => "EPERM",
            ENOENT => "ENOENT",
            EINTR => "EINTR",
            EIO => "EIO",
            EBADF => "EBADF",
            EAGAIN => "EAGAIN",
            ENOMEM => "ENOMEM",
            EACCES => "EACCES",
            EFAULT => "EFAULT",
            EBUSY => "EBUSY",
            EEXIST => "EEXIST",
            EINVAL => "EINVAL",
            EPIPE => "EPIPE",
            ENOSYS => "ENOSYS",
            EOPNOTSUPP => "EOPNOTSUPP",
            EADDRINUSE => "EADDRINUSE",
            _ => "ERRNO",
        }
    }
}

impl fmt::Display for LinuxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LinuxError({} / {})", self.name(), self.0)
    }
}

impl std::error::Error for LinuxError {}

impl From<LinuxError> for std::io::Error {
    #[inline]
    fn from(err: LinuxError) -> Self {
        err.to_io_error()
    }
}

impl From<std::io::Error> for LinuxError {
    #[inline]
    fn from(err: std::io::Error) -> Self {
        Self::from_io_error(&err)
    }
}
