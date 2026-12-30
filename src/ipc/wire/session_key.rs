//! Atomic per-boot 256-bit KMAC256 IPC session key handoff (`hpwd-<session_id>.key`).
//!
//! Enforces `0600` (Linux `umask`/`chmod`/`O_NOFOLLOW`+`fstat`) or owner-only SDDL
//! (`CREATE_NEW` on Windows), atomic temp+rename, CSPRNG temp suffix, and safe wipe on `Drop`.

use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::ipc::unix::abi::sanitize_session_id;
use crate::ipc::wire::auth::IpcAuthToken;
use crate::ipc::IpcError;
use crate::lowlevel::memory::zeroize::zeroize_slice;
use crate::os::win32::random_array;

use super::session_key_os::write_owner_only_tmp;
use super::session_key_rw::{open_key_readonly, wipe_and_remove};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// RAII handle to `hpwd-<session_id>.key`; safely wipes and deletes on `Drop`.
#[derive(Debug)]
pub struct SessionKeyFile {
    path: PathBuf,
    file_id: Option<(u64, u64)>,
}

impl SessionKeyFile {
    /// Atomically writes a 32-byte KMAC256 secret to `<dir>/hpwd-<session_id>.key` owner-only.
    pub fn write_atomic(dir: &Path, session_id: &str, key: &[u8; 32]) -> Result<Self, IpcError> {
        if dir.as_os_str().is_empty() {
            return Err(IpcError::InvalidPipeName("ipc key dir must not be empty".into()));
        }
        let final_path = format_session_key_path(dir, session_id)?;
        let sid = sanitize_session_id(session_id)?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce: [u8; 8] = random_array()
            .map_err(|e| IpcError::OsError { func: "random_array", code: e.code() })?;
        let mut hex = String::with_capacity(16);
        for b in nonce {
            let _ = write!(hex, "{b:02x}");
        }
        let tmp = dir.join(format!(".hpwd-{sid}.{}.{seq}.{hex}.tmp", std::process::id()));
        let file_id = write_owner_only_tmp(dir, &tmp, key)?;
        if let Err(e) = fs::rename(&tmp, &final_path) {
            wipe_and_remove(&tmp, file_id);
            return Err(IpcError::from(e));
        }
        #[cfg(target_os = "linux")]
        if let Err(e) = crate::ipc::unix::abi::chmod_path(&final_path, 0o600) {
            wipe_and_remove(&final_path, file_id);
            return Err(e);
        }
        Ok(Self { path: final_path, file_id })
    }

    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SessionKeyFile {
    fn drop(&mut self) {
        wipe_and_remove(&self.path, self.file_id);
    }
}

/// Validates `session_id` and returns `<dir>/hpwd-<session_id>.key`.
pub fn format_session_key_path(dir: &Path, session_id: &str) -> Result<PathBuf, IpcError> {
    if dir.as_os_str().is_empty() {
        return Err(IpcError::InvalidPipeName("ipc key dir must not be empty".into()));
    }
    Ok(dir.join(format!("hpwd-{}.key", sanitize_session_id(session_id)?)))
}

/// Resolves the default runtime directory, returning `Err` on Windows when `LOCALAPPDATA`
/// is missing instead of falling back to an insecure shared temp directory.
pub fn try_default_ipc_key_dir() -> Result<PathBuf, IpcError> {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var("LOCALAPPDATA").ok().filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local).join("new_hpw").join("run"));
        }
        Err(IpcError::InvalidPipeName("LOCALAPPDATA is not set; refusing temp key dir fallback".into()))
    }
    #[cfg(not(windows))]
    {
        Ok(crate::ipc::unix::default_runtime_dir())
    }
}

/// Resolves the default runtime directory for per-boot IPC session key files.
/// Returns an empty `PathBuf` (rejected fail-closed by read/write) if `LOCALAPPDATA` is unset.
pub fn default_ipc_key_dir() -> PathBuf {
    try_default_ipc_key_dir().unwrap_or_default()
}

/// Reads the 32-byte key from `<dir>/hpwd-<session_id>.key`, enforcing `O_NOFOLLOW`+`fstat`
/// on Linux, zeroizing the stack buffer, and returning an [`IpcAuthToken`].
pub fn read_session_key(dir: &Path, session_id: &str) -> Result<IpcAuthToken, IpcError> {
    let path = format_session_key_path(dir, session_id)?;
    let mut file = open_key_readonly(&path)?;
    let (mut buf, mut total) = ([0u8; 33], 0usize);
    while total < buf.len() {
        match file.read(&mut buf[total..])? {
            0 => break,
            n => total += n,
        }
    }
    let res = if total == 32 {
        IpcAuthToken::from_slice(&buf[..32])
    } else {
        Err(IpcError::AuthFailed)
    };
    zeroize_slice(&mut buf);
    res
}