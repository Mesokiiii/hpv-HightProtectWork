//! Atomic per-boot 256-bit KMAC256 IPC session key handoff (`hpwd-<session_id>.key`).
//!
//! Enforces `0600` (Linux `umask`/`chmod`) or owner-only SDDL (`CreateFileW` on Windows),
//! atomic temp+rename, and zeroing + unlink on `Drop`. Never uses CLI args or env vars.

use core::sync::atomic::{AtomicU64, Ordering};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::ipc::unix::abi::sanitize_session_id;
use crate::ipc::wire::auth::IpcAuthToken;
use crate::ipc::IpcError;
use crate::lowlevel::memory::zeroize::zeroize_slice;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// RAII handle to `hpwd-<session_id>.key`; overwrites with zeros and deletes on `Drop`.
#[derive(Debug)]
pub struct SessionKeyFile { path: PathBuf }

impl SessionKeyFile {
    /// Atomically writes a 32-byte KMAC256 secret to `<dir>/hpwd-<session_id>.key` owner-only.
    pub fn write_atomic(dir: &Path, session_id: &str, key: &[u8; 32]) -> Result<Self, IpcError> {
        let final_path = format_session_key_path(dir, session_id)?;
        let sid = sanitize_session_id(session_id)?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".hpwd-{sid}.{}.{seq}.tmp", std::process::id()));
        write_owner_only_tmp(dir, &tmp, key).inspect_err(|_| wipe_and_remove(&tmp))?;
        fs::rename(&tmp, &final_path).map_err(IpcError::from).inspect_err(|_| wipe_and_remove(&tmp))?;
        #[cfg(target_os = "linux")]
        let _ = crate::ipc::unix::abi::chmod_path(&final_path, 0o600);
        Ok(Self { path: final_path })
    }

    #[inline] pub fn path(&self) -> &Path { &self.path }
}

impl Drop for SessionKeyFile {
    fn drop(&mut self) { wipe_and_remove(&self.path); }
}

/// Validates `session_id` and returns `<dir>/hpwd-<session_id>.key`.
pub fn format_session_key_path(dir: &Path, session_id: &str) -> Result<PathBuf, IpcError> {
    Ok(dir.join(format!("hpwd-{}.key", sanitize_session_id(session_id)?)))
}

/// Resolves the default runtime directory for per-boot IPC session key files.
pub fn default_ipc_key_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var("LOCALAPPDATA").ok().filter(|v| !v.is_empty()) {
            return PathBuf::from(local).join("new_hpw").join("run");
        }
        std::env::temp_dir().join("new_hpw").join("run")
    }
    #[cfg(not(windows))]
    { crate::ipc::unix::default_runtime_dir() }
}

/// Reads the 32-byte key from `<dir>/hpwd-<session_id>.key`, zeroizes temp buffer, returns token.
pub fn read_session_key(dir: &Path, session_id: &str) -> Result<IpcAuthToken, IpcError> {
    let path = format_session_key_path(dir, session_id)?;
    let meta = fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(IpcError::PeerRejected("session key must be a regular file".into()));
    }
    #[cfg(target_os = "linux")]
    if (std::os::unix::fs::MetadataExt::mode(&meta) & 0o077) != 0 {
        return Err(IpcError::PeerRejected("session key permissions too broad".into()));
    }
    let mut file = fs::File::open(&path)?;
    let (mut buf, mut total) = ([0u8; 33], 0usize);
    while total < buf.len() {
        match file.read(&mut buf[total..])? { 0 => break, n => total += n }
    }
    let res = if total == 32 { IpcAuthToken::from_slice(&buf[..32]) } else { Err(IpcError::AuthFailed) };
    zeroize_slice(&mut buf);
    res
}

#[cfg(windows)]
fn write_owner_only_tmp(dir: &Path, tmp: &Path, key: &[u8; 32]) -> Result<(), IpcError> {
    use core::ptr;
    use crate::ipc::pipe::win_acl::build_pipe_security_descriptor;
    use crate::os::win32::ffi::constants::{CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE, GENERIC_WRITE};
    use crate::os::win32::ffi::kernel32::{CreateFileW, FlushFileBuffers, OwnedHandle, WriteFile};
    use crate::os::win32::ffi::types::{to_wide_null, DWORD};
    use crate::os::win32::Win32Error;
    fs::create_dir_all(dir)?;
    let sd = build_pipe_security_descriptor()?;
    let sa = sd.security_attributes(false);
    let wide = to_wide_null(tmp.to_string_lossy().as_ref());
    // SAFETY: `wide` is NUL-terminated UTF-16; `sa` borrows live `sd`; `OwnedHandle` owns result.
    let handle = unsafe {
        let raw = CreateFileW(wide.as_ptr(), GENERIC_WRITE, FILE_SHARE_NONE, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, ptr::null_mut());
        OwnedHandle::from_raw_or_last_err(raw).map_err(|e| IpcError::OsError { func: "CreateFileW", code: e.code() })?
    };
    let mut written: DWORD = 0;
    // SAFETY: `handle` is open for write; `key` has 32 readable bytes; flush commits before rename.
    if unsafe { WriteFile(handle.as_raw(), key.as_ptr().cast(), 32, &mut written, ptr::null_mut()) } == 0 || written != 32 {
        return Err(IpcError::OsError { func: "WriteFile", code: Win32Error::last_error().code() });
    }
    if unsafe { FlushFileBuffers(handle.as_raw()) } == 0 {
        return Err(IpcError::OsError { func: "FlushFileBuffers", code: Win32Error::last_error().code() });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn write_owner_only_tmp(dir: &Path, tmp: &Path, key: &[u8; 32]) -> Result<(), IpcError> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use crate::ipc::unix::abi::{chmod_path, set_umask, DEFAULT_DIR_MODE, DEFAULT_SOCKET_MODE};
    let old_mask = set_umask(0o077);
    let res = (|| -> Result<(), IpcError> {
        fs::DirBuilder::new().recursive(true).mode(DEFAULT_DIR_MODE).create(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(IpcError::InvalidPipeName("ipc key dir must not be a symlink".into()));
        }
        let mut f = OpenOptions::new().write(true).create_new(true).mode(DEFAULT_SOCKET_MODE).open(tmp)?;
        f.write_all(key)?;
        f.sync_all()?;
        chmod_path(tmp, DEFAULT_SOCKET_MODE)
    })();
    let _ = set_umask(old_mask);
    res
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn write_owner_only_tmp(dir: &Path, tmp: &Path, key: &[u8; 32]) -> Result<(), IpcError> {
    fs::create_dir_all(dir)?;
    let mut f = OpenOptions::new().write(true).create_new(true).open(tmp)?;
    f.write_all(key)?;
    Ok(f.sync_all()?)
}

fn wipe_and_remove(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_file() && !meta.file_type().is_symlink() {
            if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
                let _ = f.write_all(&[0u8; 32]);
                let _ = f.sync_all();
            }
        }
        let _ = fs::remove_file(path);
    }
}
