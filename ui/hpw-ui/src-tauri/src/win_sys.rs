//! Hardened Windows `System32` executable path resolution via `GetSystemDirectoryW`.

#[cfg(windows)]
use std::path::PathBuf;

/// Resolves an executable strictly inside `%SystemRoot%\System32` (zero `PATH` search).
#[cfg(windows)]
pub fn system32_exe(name: &str) -> Result<PathBuf, String> {
    if name.is_empty() || name.contains(['/', '\\', ':', '\0']) || name.contains("..") {
        return Err("invalid system executable name".to_owned());
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buf = [0u16; 260];
    // SAFETY: `buf` is a writable UTF-16 buffer of exact capacity `buf.len()`.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let dir = if len > 0 && len < buf.len() {
        String::from_utf16_lossy(&buf[..len])
    } else if len >= buf.len() {
        let mut dyn_buf = vec![0u16; len + 1];
        // SAFETY: `dyn_buf` has capacity `len + 1` as requested by Win32.
        let n = unsafe { GetSystemDirectoryW(dyn_buf.as_mut_ptr(), dyn_buf.len() as u32) } as usize;
        if n == 0 || n >= dyn_buf.len() {
            return Err("GetSystemDirectoryW failed".to_owned());
        }
        String::from_utf16_lossy(&dyn_buf[..n])
    } else {
        return Err("GetSystemDirectoryW failed".to_owned());
    };
    let full = PathBuf::from(dir).join(name);
    if !full.is_file() {
        return Err(format!("system executable not found: {}", full.display()));
    }
    Ok(full)
}
