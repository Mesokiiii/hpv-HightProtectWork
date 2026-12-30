//! Atomic, symlink/reparse-safe journal filesystem I/O.

use core::sync::atomic::{AtomicU64, Ordering};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub use super::pid_probe::is_pid_alive;
use crate::os::net::OsNetError;

/// On-disk crash-recovery network state journal filename inside `data_dir`.
pub const JOURNAL_FILE_NAME: &str = "net_state.journal";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(all(target_os = "linux", not(any(target_arch = "aarch64", target_arch = "arm"))))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
const O_NOFOLLOW: i32 = 0x0100;

/// Returns the canonical path to `net_state.journal` inside `data_dir`.
#[inline]
pub fn journal_path(data_dir: &Path) -> PathBuf {
    data_dir.join(JOURNAL_FILE_NAME)
}

#[cfg(windows)]
fn reject_reparse_point(path: &Path) -> Result<(), OsNetError> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    match fs::symlink_metadata(path) {
        Ok(meta) if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 => {
            Err(OsNetError::InvalidInput("refusing to follow Windows reparse point for journal"))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(OsNetError::io("journal symlink_metadata", e)),
    }
}

#[cfg(not(windows))]
#[inline]
fn reject_reparse_point(_path: &Path) -> Result<(), OsNetError> { Ok(()) }

fn open_unique_tmp(data_dir: &Path, prefix: &str) -> Result<(PathBuf, fs::File), OsNetError> {
    let pid = std::process::id();
    for _ in 0..8 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let ns = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let tmp = data_dir.join(format!("{prefix}.{pid}.{seq}.{ns}.tmp"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(O_NOFOLLOW);
        }
        match opts.open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(OsNetError::io("journal create unique tmp", e)),
        }
    }
    Err(OsNetError::io("journal create unique tmp", "exhausted unique temp attempts"))
}

/// Atomically writes `bytes` to `net_state.journal` via unique `create_new` tmp + `sync_all` + `rename` + dir `fsync`.
pub(crate) fn write_atomic(data_dir: &Path, bytes: &[u8]) -> Result<PathBuf, OsNetError> {
    fs::create_dir_all(data_dir).map_err(|e| OsNetError::io("journal create_dir_all", e))?;
    let dst = journal_path(data_dir);
    reject_reparse_point(&dst)?;
    let (tmp, mut file) = open_unique_tmp(data_dir, JOURNAL_FILE_NAME)?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(OsNetError::io("journal write/sync tmp", e));
    }
    drop(file);
    reject_reparse_point(&dst)?;
    if let Err(e) = fs::rename(&tmp, &dst) {
        let _ = fs::remove_file(&tmp);
        return Err(OsNetError::io("journal rename", e));
    }
    #[cfg(unix)]
    fs::File::open(data_dir)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| OsNetError::io("journal fsync dir", e))?;
    Ok(dst)
}

/// Reads raw bytes from `net_state.journal`, refusing symlinks/reparse points; `Ok(None)` if absent.
pub(crate) fn read_file(data_dir: &Path) -> Result<Option<Vec<u8>>, OsNetError> {
    let dst = journal_path(data_dir);
    reject_reparse_point(&dst)?;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW);
    }
    let mut file = match opts.open(&dst) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(OsNetError::io("journal read open", e)),
    };
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|e| OsNetError::io("journal read", e))?;
    Ok(Some(buf))
}

/// Preserves a corrupt journal under a unique `.corrupt.*` filename before cleanup.
pub(crate) fn backup_corrupt_journal(data_dir: &Path) -> Result<PathBuf, OsNetError> {
    let bytes = read_file(data_dir)?.unwrap_or_default();
    let (backup, mut file) = open_unique_tmp(data_dir, "net_state.journal.corrupt")?;
    if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&backup);
        return Err(OsNetError::io("journal backup write", e));
    }
    Ok(backup)
}

/// Idempotently removes `net_state.journal` if present.
pub(crate) fn remove_file(data_dir: &Path) -> Result<(), OsNetError> {
    let dst = journal_path(data_dir);
    reject_reparse_point(&dst)?;
    match fs::remove_file(&dst) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(OsNetError::io("journal remove", e)),
    }
}
