//! Trusted `System32` executable path resolution via `GetSystemDirectoryW`.

use std::path::PathBuf;

/// Resolves `name` inside the OS Windows system directory (never trusting `SystemRoot`).
#[cfg(windows)]
pub(crate) fn system32_bin(name: &str) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    #[allow(non_snake_case)]
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    }

    let mut buf = [0u16; 260];
    // SAFETY: `buf` holds `buf.len()` UTF-16 code units; return length excludes trailing NUL.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len > 0 && len < buf.len() {
        return PathBuf::from(OsString::from_wide(&buf[..len])).join(name);
    }
    if len >= buf.len() {
        let mut big = vec![0u16; len + 1];
        let len2 = unsafe { GetSystemDirectoryW(big.as_mut_ptr(), big.len() as u32) } as usize;
        if len2 > 0 && len2 < big.len() {
            return PathBuf::from(OsString::from_wide(&big[..len2])).join(name);
        }
    }
    PathBuf::from(r"C:\Windows\System32").join(name)
}
