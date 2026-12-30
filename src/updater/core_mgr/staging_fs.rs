//! Shared random temp naming, `symlink_metadata`, Unix `+x` mode, and parent `fsync` helpers.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use crate::os::win32::entropy::random_array;
use crate::updater::error::UpdateError;

const HEX_LUT: &[u8; 16] = b"0123456789abcdef";

/// Generates a unique `<dir>/<prefix>.<pid>.<16-hex-rand>.<suffix>` path using OS CSPRNG.
pub(crate) fn unique_temp_path(dir: &Path, prefix: &str, suffix: &str) -> Result<PathBuf, UpdateError> {
    let rand = random_array::<8>().map_err(|_| UpdateError::Io(ErrorKind::Other))?;
    let mut hex = [0u8; 16];
    for (i, &b) in rand.iter().enumerate() {
        hex[i * 2] = HEX_LUT[(b >> 4) as usize];
        hex[i * 2 + 1] = HEX_LUT[(b & 0x0F) as usize];
    }
    let hex_str = core::str::from_utf8(&hex).unwrap_or("0000000000000000");
    Ok(dir.join(format!("{prefix}.{}.{hex_str}.{suffix}", std::process::id())))
}

/// Returns `Ok(Some(meta))` without following symlinks, or `Ok(None)` if not found.
pub(crate) fn symlink_meta_opt(path: &Path) -> Result<Option<fs::Metadata>, UpdateError> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(UpdateError::from(e)),
    }
}

/// Writes `bytes` to a brand-new exclusive file (`create_new(true)`) and calls `sync_all()`.
pub(crate) fn write_synced_new(path: &Path, bytes: &[u8]) -> Result<(), UpdateError> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    if let Err(err) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(UpdateError::from(err));
    }
    Ok(())
}

/// Copies `src` to a brand-new exclusive file `dst` (`create_new(true)`) and calls `sync_all()`.
pub(crate) fn copy_synced_new(src: &Path, dst: &Path) -> Result<(), UpdateError> {
    let mut reader = File::open(src)?;
    let mut writer = OpenOptions::new().write(true).create_new(true).open(dst)?;
    let mut buf = [0u8; 16 * 1024];
    let res = (|| -> std::io::Result<()> {
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.sync_all()
    })();
    if let Err(err) = res {
        drop(writer);
        let _ = fs::remove_file(dst);
        return Err(UpdateError::from(err));
    }
    Ok(())
}

/// Sets or preserves executable mode bits on Unix (`0o755` default, or preserved `prev_mode | 0o100`).
#[cfg(unix)]
pub(crate) fn apply_exec_mode(path: &Path, prev_mode: Option<u32>) -> Result<(), UpdateError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = match prev_mode {
        Some(m) => (m & 0o777) | 0o100,
        None => 0o755,
    };
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(UpdateError::from)
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn apply_exec_mode(_path: &Path, _prev_mode: Option<u32>) -> Result<(), UpdateError> {
    Ok(())
}

/// Extracts Unix permission bits from `meta` (returns `None` on non-Unix).
#[cfg(unix)]
#[inline]
pub(crate) fn file_mode_of(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.mode() & 0o777)
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn file_mode_of(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// Flushes the directory entry metadata containing `path` on Unix.
#[cfg(unix)]
pub(crate) fn sync_parent_dir(path: &Path) {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn sync_parent_dir(_path: &Path) {}
