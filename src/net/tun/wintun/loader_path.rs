//! Strict absolute local DLL path canonicalization and Authenticode gate for Wintun.

#[cfg(windows)]
use std::path::{Path, PathBuf};

#[cfg(windows)]
use crate::net::tun::TunError;
#[cfg(windows)]
use crate::os::win32::ffi::wintrust::verify_authenticode_file;

/// Rejects relative paths with separators, UNC / NT object paths, drive-relative paths,
/// and symlinks resolving off-host; requires valid Authenticode signature before load.
#[cfg(windows)]
pub(super) fn resolve_trusted_dll_path(path: &str) -> Result<String, TunError> {
    if path.is_empty() || path.contains('\0') {
        return Err(TunError::DllNotFound);
    }
    if path.contains('\\') || path.contains('/') {
        if is_unc_or_device_path(path) || !Path::new(path).is_absolute() {
            return Err(TunError::DllNotFound);
        }
        let local = canonicalize_local_path(Path::new(path))?;
        verify_authenticode_file(&local, false).map_err(|_| TunError::DllNotFound)?;
        return Ok(local);
    }
    // Bare filename (e.g. `load_default()`): disallow `:` (drive-relative / ADS) and `.`/`..`.
    if path.contains(':') || path == "." || path == ".." {
        return Err(TunError::DllNotFound);
    }
    for cand in default_dll_candidates(path) {
        if let Ok(local) = canonicalize_local_path(&cand) {
            if verify_authenticode_file(&local, false).is_ok() {
                return Ok(local);
            }
        }
    }
    Err(TunError::DllNotFound)
}

#[cfg(windows)]
fn is_unc_or_device_path(path: &str) -> bool {
    let b = path.as_bytes();
    path.starts_with(r"\\")
        || path.starts_with("//")
        || path.starts_with(r"\??\")
        || (b.len() >= 4 && b[0] == b'\\' && b[1] == b'.' && b[2] == b'\\')
}

#[cfg(windows)]
fn canonicalize_local_path(path: &Path) -> Result<String, TunError> {
    let canon = std::fs::canonicalize(path).map_err(|_| TunError::DllNotFound)?;
    let s = canon.to_str().ok_or(TunError::DllNotFound)?;
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(s);
    if stripped.len() >= 4 && stripped[..4].eq_ignore_ascii_case("UNC\\") {
        return Err(TunError::DllNotFound);
    }
    let b = stripped.as_bytes();
    if stripped.starts_with(r"\\")
        || b.len() < 3
        || !b[0].is_ascii_alphabetic()
        || b[1] != b':'
        || b[2] != b'\\'
    {
        return Err(TunError::DllNotFound);
    }
    Ok(stripped.to_owned())
}

#[cfg(windows)]
fn default_dll_candidates(file_name: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(2);
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.join(file_name));
        }
    }
    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    dirs.push(sys_root.join("System32").join(file_name));
    dirs
}
