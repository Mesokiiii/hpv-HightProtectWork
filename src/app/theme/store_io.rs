//! Low-level symlink-safe file creation, CSPRNG nonces, `fsync(dir)`, and global store quotas.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::os::win32::entropy::random_u64;

use super::quota::{
    validate_theme_id, ThemeError, MAX_GLOBAL_THEME_BYTES, MAX_INSTALLED_THEMES,
};

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86", target_arch = "arm", target_arch = "riscv64")
))]
const UNIX_O_NOFOLLOW: i32 = 0x0002_0000;
#[cfg(any(
    target_os = "macos", target_os = "ios", target_os = "tvos", target_os = "watchos",
    target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly",
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86", target_arch = "arm", target_arch = "riscv64")),
        target_os = "macos", target_os = "ios", target_os = "tvos", target_os = "watchos",
        target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly",
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

/// Returns a cryptographically random 64-bit staging nonce from OS entropy.
pub(super) fn random_nonce() -> Result<u64, ThemeError> {
    random_u64().map_err(|e| ThemeError::Io(format!("CSPRNG error: {e}")))
}

/// Opens an existing regular file for reading with `O_NOFOLLOW` on Unix.
pub(super) fn open_no_follow_read(path: &Path) -> Result<File, std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    if UNIX_O_NOFOLLOW != 0 {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    opts.open(path)
}

/// Creates a brand-new file (`create_new(true)` + Unix `O_NOFOLLOW`), writes all bytes, and `sync_all()`.
pub(super) fn write_new_synced(path: &Path, data: &[u8]) -> Result<(), ThemeError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        if UNIX_O_NOFOLLOW != 0 {
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
    }
    let mut file = opts.open(path).map_err(|e| ThemeError::Io(e.to_string()))?;
    file.write_all(data).map_err(|e| ThemeError::Io(e.to_string()))?;
    file.sync_all().map_err(|e| ThemeError::Io(e.to_string()))
}

/// Flushes directory metadata durability on Unix (`fsync(dir)`).
pub(super) fn sync_dir(dir: &Path) -> Result<(), ThemeError> {
    #[cfg(unix)]
    {
        File::open(dir)
            .and_then(|f| f.sync_all())
            .map_err(|e| ThemeError::Io(format!("fsync dir: {e}")))?;
    }
    let _ = dir;
    Ok(())
}

/// Enforces global maximum theme count (`32`) and aggregate footprint (`32 MiB`) before install.
pub(super) fn enforce_global_quota(root: &Path, theme_id: &str, new_bytes: usize) -> Result<(), ThemeError> {
    let mut theme_count = 0usize;
    let mut total_bytes: u64 = new_bytes as u64;
    let Ok(entries) = fs::read_dir(root) else {
        if new_bytes > MAX_GLOBAL_THEME_BYTES {
            return Err(ThemeError::QuotaExceeded("exceeds 32 MiB global theme quota"));
        }
        return Ok(());
    };
    for ent in entries.flatten() {
        let Some(name) = ent.file_name().to_str().map(str::to_owned) else { continue };
        if name == theme_id || validate_theme_id(&name).is_err() {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        theme_count += 1;
        total_bytes = total_bytes.saturating_add(dir_size_bounded(&path));
    }
    if theme_count >= MAX_INSTALLED_THEMES {
        return Err(ThemeError::QuotaExceeded("exceeds max 32 installed themes"));
    }
    if total_bytes > MAX_GLOBAL_THEME_BYTES as u64 {
        return Err(ThemeError::QuotaExceeded("exceeds 32 MiB global theme quota"));
    }
    Ok(())
}

fn dir_size_bounded(dir: &Path) -> u64 {
    let mut sum = 0u64;
    let Ok(entries) = fs::read_dir(dir) else { return 0 };
    for ent in entries.flatten() {
        let p = ent.path();
        let Ok(m) = fs::symlink_metadata(&p) else { continue };
        if m.file_type().is_symlink() { continue; }
        if m.is_file() {
            sum = sum.saturating_add(m.len());
        } else if m.is_dir() {
            sum = sum.saturating_add(dir_size_bounded(&p));
        }
    }
    sum
}
