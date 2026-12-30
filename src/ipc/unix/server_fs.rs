//! Linux filesystem preparation, umask guard, socket timeouts, and anti-hijack cleanup.

#[cfg(target_os = "linux")]
use std::io::ErrorKind;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::sync::{Mutex, MutexGuard};
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
use crate::ipc::IpcError;
#[cfg(target_os = "linux")]
use super::abi::{chmod_path, current_euid, set_umask, DEFAULT_DIR_MODE};

/// Default `SO_RCVTIMEO` / `SO_SNDTIMEO` applied to accepted and connected UDS streams.
#[cfg(target_os = "linux")]
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(target_os = "linux")]
static UMASK_LOCK: Mutex<()> = Mutex::new(());

/// Process-wide serialized `umask(0o077)` guard that restores the prior mask on drop.
#[cfg(target_os = "linux")]
pub(crate) struct UmaskGuard<'a> {
    prev: u32,
    _lock: MutexGuard<'a, ()>,
}

#[cfg(target_os = "linux")]
impl<'a> UmaskGuard<'a> {
    pub(crate) fn private() -> Self {
        let lock = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = set_umask(0o077);
        Self { prev, _lock: lock }
    }
}

#[cfg(target_os = "linux")]
impl Drop for UmaskGuard<'_> {
    fn drop(&mut self) { let _ = set_umask(self.prev); }
}

/// Applies `SO_RCVTIMEO` and `SO_SNDTIMEO` to a Linux `UnixStream`.
#[cfg(target_os = "linux")]
pub(crate) fn set_stream_timeouts(stream: &UnixStream) -> Result<(), IpcError> {
    stream.set_read_timeout(Some(IPC_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IPC_IO_TIMEOUT))?;
    Ok(())
}

/// Returns `true` for shared system root directories that are legitimately root-owned.
#[cfg(target_os = "linux")]
pub(crate) fn is_shared_root(path: &Path) -> bool {
    matches!(path.to_str(), Some("/" | "/tmp" | "/var/tmp" | "/run"))
}

/// Verifies `path` is a non-symlink socket owned by `current_euid()` and returns `(dev, ino)`.
#[cfg(target_os = "linux")]
pub(crate) fn socket_file_id(path: &Path) -> Result<(u64, u64), IpcError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(IpcError::InvalidPipeName("bound path is not a regular unix socket".into()));
    }
    if meta.uid() != current_euid() {
        return Err(IpcError::PeerRejected("bound unix socket owner mismatch".into()));
    }
    Ok((meta.dev(), meta.ino()))
}

/// Unlinks `path` ONLY if it is still a socket matching `(dev, ino)`.
#[cfg(target_os = "linux")]
pub(crate) fn remove_if_same_socket(path: &Path, expected: (u64, u64)) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() && meta.dev() == expected.0 && meta.ino() == expected.1 {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Creates the parent runtime directory with mode `0700` and verifies ownership/non-symlink.
#[cfg(target_os = "linux")]
pub(crate) fn prepare_parent_dir(socket_path: &Path) -> Result<(), IpcError> {
    let Some(parent) = socket_path.parent() else { return Ok(()); };
    if parent.as_os_str().is_empty() { return Ok(()); }
    {
        let _umask = UmaskGuard::private();
        std::fs::DirBuilder::new().recursive(true).mode(DEFAULT_DIR_MODE).create(parent)?;
    }
    if !is_shared_root(parent) {
        let meta = std::fs::symlink_metadata(parent)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(IpcError::InvalidPipeName("runtime parent directory must not be a symlink".into()));
        }
        if meta.uid() != current_euid() {
            return Err(IpcError::PeerRejected("runtime parent directory owner mismatch".into()));
        }
        chmod_path(parent, DEFAULT_DIR_MODE)?;
    }
    Ok(())
}

/// Removes an existing stale socket owned by `current_euid()` ONLY when `connect()` fails with
/// `ECONNREFUSED`/`ENOENT`. Refuses to unlink non-sockets, symlinks, foreign sockets, or live daemons.
#[cfg(target_os = "linux")]
pub(crate) fn cleanup_stale_socket(socket_path: &Path) -> Result<(), IpcError> {
    let meta = match std::fs::symlink_metadata(socket_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(IpcError::from(e)),
    };
    if !meta.file_type().is_socket() {
        return Err(IpcError::InvalidPipeName("target path exists and is not a unix socket".into()));
    }
    if meta.uid() != current_euid() {
        return Err(IpcError::PeerRejected("refusing to remove unix socket owned by another uid".into()));
    }
    match UnixStream::connect(socket_path) {
        Ok(live) => {
            drop(live);
            Err(IpcError::Io("refusing to hijack active unix socket daemon".into()))
        }
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {
            match std::fs::remove_file(socket_path) {
                Ok(()) => Ok(()),
                Err(rm) if rm.kind() == ErrorKind::NotFound => Ok(()),
                Err(rm) => Err(IpcError::from(rm)),
            }
        }
        Err(e) => Err(IpcError::from(e)),
    }
}
