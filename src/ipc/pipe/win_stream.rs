//! Safe `Read + Write` stream wrapper over a Win32 Named Pipe `OwnedHandle`.

#[cfg(windows)]
use core::ptr;
#[cfg(windows)]
use std::io::{self, Read, Write};

#[cfg(windows)]
use crate::os::win32::ffi::constants::ERROR_BROKEN_PIPE;
#[cfg(windows)]
use crate::os::win32::ffi::kernel32::{
    DisconnectNamedPipe, FlushFileBuffers, OwnedHandle, ReadFile, WriteFile,
};
#[cfg(windows)]
use crate::os::win32::ffi::types::{DWORD, HANDLE};
#[cfg(windows)]
use crate::os::win32::Win32Error;

/// Connected Windows Named Pipe endpoint implementing `std::io::Read` and `Write`.
#[cfg(windows)]
pub struct WinNamedPipeStream {
    handle: OwnedHandle,
    is_server_end: bool,
}

#[cfg(windows)]
impl WinNamedPipeStream {
    pub(crate) const fn new(handle: OwnedHandle, is_server_end: bool) -> Self {
        Self {
            handle,
            is_server_end,
        }
    }

    /// Borrows the underlying raw Win32 pipe `HANDLE`.
    #[inline]
    pub const fn as_raw_handle(&self) -> HANDLE {
        self.handle.as_raw()
    }
}

#[cfg(windows)]
impl Read for WinNamedPipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let to_read = buf.len().min(u32::MAX as usize) as DWORD;
        let mut read_bytes: DWORD = 0;
        // SAFETY: `self.handle` is an open pipe; `buf` is writable for `to_read` bytes.
        let ok = unsafe {
            ReadFile(
                self.handle.as_raw(),
                buf.as_mut_ptr().cast(),
                to_read,
                &mut read_bytes,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            return Ok(read_bytes as usize);
        }
        let err = Win32Error::last_error();
        if err.code() == ERROR_BROKEN_PIPE {
            Ok(0)
        } else {
            Err(err.to_io_error())
        }
    }
}

#[cfg(windows)]
impl Write for WinNamedPipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let to_write = buf.len().min(u32::MAX as usize) as DWORD;
        let mut written: DWORD = 0;
        // SAFETY: `self.handle` is an open pipe; `buf` is readable for `to_write` bytes.
        let ok = unsafe {
            WriteFile(
                self.handle.as_raw(),
                buf.as_ptr().cast(),
                to_write,
                &mut written,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            Ok(written as usize)
        } else {
            Err(Win32Error::last_error().to_io_error())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // SAFETY: `self.handle` is an open pipe handle.
        if unsafe { FlushFileBuffers(self.handle.as_raw()) } != 0 {
            Ok(())
        } else {
            Err(Win32Error::last_error().to_io_error())
        }
    }
}

#[cfg(windows)]
impl Drop for WinNamedPipeStream {
    fn drop(&mut self) {
        if self.is_server_end {
            // SAFETY: Flush and disconnect server pipe instance before `OwnedHandle` closes it.
            unsafe {
                let _ = FlushFileBuffers(self.handle.as_raw());
                let _ = DisconnectNamedPipe(self.handle.as_raw());
            }
        }
    }
}
