//! Zero-dependency Win32 raw FFI bindings, OS CSPRNG entropy, and locked secret memory.

pub mod entropy;
pub mod ffi;
pub mod memory;

#[cfg(test)]
mod tests;

use core::fmt;

pub use entropy::{fill_random, random_array};
pub use ffi::handle::OwnedHandle;
pub use ffi::types::to_wide_null;
pub use memory::{set_below_normal_priority, trim_working_set, LockedSecret};

/// Raw Windows error code (`DWORD` from `GetLastError` or `NTSTATUS` cast to `u32`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Win32Error(pub u32);

impl Win32Error {
    /// No error (`ERROR_SUCCESS`).
    pub const SUCCESS: Self = Self(0);

    /// Captures the calling thread's last Win32 error code via `GetLastError`.
    #[inline]
    pub fn last_error() -> Self {
        #[cfg(windows)]
        {
            // SAFETY: `GetLastError` is thread-local and always safe to call.
            Self(unsafe { ffi::kernel32::GetLastError() })
        }
        #[cfg(not(windows))]
        {
            Self(0)
        }
    }

    /// Constructs an error from a raw `DWORD` Win32 error code.
    #[inline]
    pub const fn from_code(code: u32) -> Self {
        Self(code)
    }

    /// Constructs an error from an `NTSTATUS` return value.
    #[inline]
    pub const fn from_ntstatus(status: i32) -> Self {
        Self(status as u32)
    }

    /// Returns the raw numeric error code.
    #[inline]
    pub const fn code(self) -> u32 {
        self.0
    }

    /// Returns `true` if the error code represents success (`0`).
    #[inline]
    pub const fn is_ok(self) -> bool {
        self.0 == 0
    }

    /// Converts this raw Win32 error into a standard `std::io::Error`.
    #[inline]
    pub fn to_io_error(self) -> std::io::Error {
        std::io::Error::from_raw_os_error(self.0 as i32)
    }
}

impl fmt::Display for Win32Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Win32Error(0x{:08X} / {})", self.0, self.0)
    }
}

impl std::error::Error for Win32Error {}

impl From<Win32Error> for std::io::Error {
    #[inline]
    fn from(err: Win32Error) -> Self {
        err.to_io_error()
    }
}
