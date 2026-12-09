//! Pure-Rust Linux CSPRNG via `getrandom(2)` with `EINTR`/partial-fill loops and `/dev/urandom` fallback.

use super::errno::{LinuxError, ENOSYS};
#[cfg(target_os = "linux")]
use super::errno::{last_errno, EIO};

/// `getrandom(2)` flag: return `EAGAIN` instead of blocking if pool is uninitialized.
pub const GRND_NONBLOCK: u32 = 0x0001;
/// `getrandom(2)` flag: draw from `/dev/random` pool (rarely needed on modern kernels).
pub const GRND_RANDOM: u32 = 0x0002;

#[cfg(target_os = "linux")]
const MAX_GETRANDOM_CHUNK: usize = 1 << 24;

#[cfg(target_os = "linux")]
mod ffi {
    extern "C" {
        pub fn getrandom(buf: *mut u8, buflen: usize, flags: u32) -> isize;
    }
}

/// Fills `buf` with cryptographically secure random bytes from Linux `getrandom(2)`.
///
/// Automatically retries on `EINTR`, loops over short reads until `buf` is completely
/// filled, and falls back to `/dev/urandom` if the running kernel returns `ENOSYS`.
pub fn fill_random(buf: &mut [u8]) -> Result<(), LinuxError> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let mut offset = 0usize;
        while offset < buf.len() {
            let chunk = (buf.len() - offset).min(MAX_GETRANDOM_CHUNK);
            // SAFETY: `offset + chunk <= buf.len()`, so the slice range is valid writable memory.
            let n = unsafe { ffi::getrandom(buf.as_mut_ptr().add(offset), chunk, 0) };
            if n > 0 {
                offset += n as usize;
                continue;
            }
            if n == 0 {
                return Err(LinuxError(EIO));
            }
            let err = last_errno();
            if err.is_eintr() {
                continue;
            }
            if err.code() == ENOSYS {
                return fill_from_urandom(&mut buf[offset..]);
            }
            return Err(err);
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(LinuxError(ENOSYS))
    }
}

#[cfg(target_os = "linux")]
fn fill_from_urandom(buf: &mut [u8]) -> Result<(), LinuxError> {
    use std::fs::File;
    use std::io::Read;

    let mut file = File::open("/dev/urandom").map_err(|e| LinuxError::from_io_error(&e))?;
    file.read_exact(buf)
        .map_err(|e| LinuxError::from_io_error(&e))
}

/// Generates a stack-allocated array `[u8; N]` filled with Linux CSPRNG entropy.
#[inline]
pub fn random_array<const N: usize>() -> Result<[u8; N], LinuxError> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}
