//! Pure-Rust OS CSPRNG backed by Windows CNG `BCryptGenRandom` (`bcrypt.dll`).

use crate::os::win32::Win32Error;

/// Selects the system-preferred RNG algorithm without opening an algorithm handle.
pub const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

/// Maximum bytes requested per single `BCryptGenRandom` call (1 GiB chunking).
#[cfg(windows)]
const MAX_CHUNK: usize = 1 << 30;

#[cfg(windows)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut core::ffi::c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

/// Fills `buf` with cryptographically secure random bytes from the OS CSPRNG.
#[inline]
pub fn fill_random(buf: &mut [u8]) -> Result<(), Win32Error> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(windows)]
    {
        for chunk in buf.chunks_mut(MAX_CHUNK) {
            // SAFETY: `chunk` is valid mutable memory of length `chunk.len() <= u32::MAX`;
            // passing null algorithm handle with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` is valid per CNG docs.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err(Win32Error::from_ntstatus(status));
            }
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        crate::os::linux::entropy::fill_random(buf)
            .map_err(|e| Win32Error::from_code(e.code() as u32))
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        use std::fs::File;
        use std::io::Read;
        let mut f = File::open("/dev/urandom")
            .map_err(|e| Win32Error::from_code(e.raw_os_error().unwrap_or(1) as u32))?;
        f.read_exact(buf)
            .map_err(|e| Win32Error::from_code(e.raw_os_error().unwrap_or(1) as u32))
    }
}

/// Generates a fixed-size stack array `[u8; N]` filled with OS CSPRNG entropy.
#[inline]
pub fn random_array<const N: usize>() -> Result<[u8; N], Win32Error> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

/// Generates a cryptographically secure random `u64`.
#[inline]
pub fn random_u64() -> Result<u64, Win32Error> {
    Ok(u64::from_ne_bytes(random_array::<8>()?))
}

/// Generates a cryptographically secure random `u32`.
#[inline]
pub fn random_u32() -> Result<u32, Win32Error> {
    Ok(u32::from_ne_bytes(random_array::<4>()?))
}
