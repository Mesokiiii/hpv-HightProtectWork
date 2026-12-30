//! OS-specific hardened file opening, unique temp-file naming, and directory fsync.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::storage::StorageError;

static COMPACT_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_TEMP_ATTEMPTS: usize = 16;

/// Opens or creates a WAL file with read/write access (Unix `0o600` + `O_NOFOLLOW`).
pub(crate) fn open_rw(path: &Path) -> Result<File, StorageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    apply_unix_hardening(&mut opts);
    Ok(opts.open(path)?)
}

/// Exclusively creates a unique sibling temp file (`create_new`, Unix `0o600` + `O_NOFOLLOW`).
pub(crate) fn open_temp_new(target: &Path) -> Result<(PathBuf, File), StorageError> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let candidate = sibling_temp_path(target);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        apply_unix_hardening(&mut opts);
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Err(StorageError::Io(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique WAL compact temp file".into(),
    ))
}

/// Flushes the parent directory entry table after atomic rename on Unix.
pub(crate) fn sync_parent_dir(path: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Builds a unique sibling temp path using PID, monotonic sequence, and timestamp nanos.
pub(crate) fn sibling_temp_path(path: &Path) -> PathBuf {
    let pid = std::process::id();
    let seq = COMPACT_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".compact.{pid}.{seq}.{nanos:x}.tmp"));
    PathBuf::from(name)
}

#[cfg(unix)]
fn apply_unix_hardening(opts: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600).custom_flags(o_nofollow());
}

#[cfg(not(unix))]
fn apply_unix_hardening(_opts: &mut OpenOptions) {}

#[cfg(unix)]
const fn o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        #[cfg(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))]
        {
            0x0000_8000
        }
        #[cfg(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x"
        ))]
        {
            0x0002_0000
        }
        #[cfg(not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x"
        )))]
        {
            0
        }
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0
    }
}
