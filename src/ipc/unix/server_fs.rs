//! Linux filesystem preparation and anti-hijack stale socket cleanup helpers.

#[cfg(target_os = "linux")]
use std::io::ErrorKind;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt};
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
use crate::ipc::IpcError;

#[cfg(target_os = "linux")]
use super::abi::{chmod_path, DEFAULT_DIR_MODE};

/// Creates the parent runtime directory with mode `0700` (skipping shared system roots).
#[cfg(target_os = "linux")]
pub(crate) fn prepare_parent_dir(socket_path: &Path) -> Result<(), IpcError> {
    let Some(parent) = socket_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(DEFAULT_DIR_MODE)
        .create(parent)?;
    let is_shared_root = matches!(parent.to_str(), Some("/" | "/tmp" | "/var/tmp" | "/run"));
    if !is_shared_root {
        let meta = std::fs::symlink_metadata(parent)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(IpcError::InvalidPipeName(
                "runtime parent directory must not be a symlink".into(),
            ));
        }
        chmod_path(parent, DEFAULT_DIR_MODE)?;
    }
    Ok(())
}

/// Removes an existing socket file ONLY if `connect()` fails with `ECONNREFUSED`/`ENOENT`.
/// Refuses to unlink non-socket files, symlinks, or active listening daemons.
#[cfg(target_os = "linux")]
pub(crate) fn cleanup_stale_socket(socket_path: &Path) -> Result<(), IpcError> {
    let meta = match std::fs::symlink_metadata(socket_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(IpcError::from(e)),
    };
    if !meta.file_type().is_socket() {
        return Err(IpcError::InvalidPipeName(
            "target path exists and is not a unix socket".into(),
        ));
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
