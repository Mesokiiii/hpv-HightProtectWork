//! Cross-platform Unix Domain Socket session ID validation and path formatting.

use std::path::{Path, PathBuf};

use crate::ipc::IpcError;

use super::abi::{
    effective_euid, MAX_SESSION_ID_LEN, MAX_UNIX_PATH_BYTES, UNIX_SOCKET_PREFIX,
    UNIX_SOCKET_SUFFIX,
};

/// Validates `session_id` (`1..=48` ASCII `[A-Za-z0-9_-]`), rejecting `/`, `..`, and NUL.
pub fn sanitize_session_id(session_id: &str) -> Result<&str, IpcError> {
    if session_id.is_empty() || session_id.len() > MAX_SESSION_ID_LEN {
        return Err(IpcError::InvalidPipeName(format!(
            "session_id length must be 1..={MAX_SESSION_ID_LEN}"
        )));
    }
    if !session_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(IpcError::InvalidPipeName(
            "session_id must contain only ASCII [A-Za-z0-9_-]".into(),
        ));
    }
    Ok(session_id)
}

/// Validates a full Unix socket path for UTF-8, absoluteness, no `..`, and `<= 107` bytes.
pub fn validate_unix_socket_path(path: &Path) -> Result<&str, IpcError> {
    let s = path
        .to_str()
        .ok_or_else(|| IpcError::InvalidPipeName("unix socket path must be valid UTF-8".into()))?;
    if s.is_empty() || s.bytes().any(|b| b == 0) {
        return Err(IpcError::InvalidPipeName("empty or NUL unix socket path".into()));
    }
    if !s.starts_with('/') && !path.is_absolute() {
        return Err(IpcError::InvalidPipeName("unix socket path must be absolute".into()));
    }
    if s.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(IpcError::InvalidPipeName("path traversal '..' rejected".into()));
    }
    if s.len() > MAX_UNIX_PATH_BYTES {
        return Err(IpcError::InvalidPipeName(format!(
            "unix socket path length {} exceeds {MAX_UNIX_PATH_BYTES} bytes",
            s.len()
        )));
    }
    Ok(s)
}

/// Formats `<runtime_dir>/newhpw-v1-<session_id>.sock` enforcing the 107-byte `sun_path` cap.
pub fn format_unix_socket_path(runtime_dir: &Path, session_id: &str) -> Result<PathBuf, IpcError> {
    let id = sanitize_session_id(session_id)?;
    let dir_str = validate_unix_socket_path(runtime_dir)?;
    let filename = format!("{UNIX_SOCKET_PREFIX}{id}{UNIX_SOCKET_SUFFIX}");
    let full = if dir_str.starts_with('/') {
        let trimmed = dir_str.trim_end_matches('/');
        if trimmed.is_empty() {
            PathBuf::from(format!("/{filename}"))
        } else {
            PathBuf::from(format!("{trimmed}/{filename}"))
        }
    } else {
        runtime_dir.join(filename)
    };
    let _ = validate_unix_socket_path(&full)?;
    Ok(full)
}

/// Resolves the private IPC runtime directory (`$XDG_RUNTIME_DIR/new_hpw` when owned
/// by `euid`, mode `0700`/no group-other bits, and not a symlink; else `/run/new_hpw`
/// when root, else `/tmp/new_hpw-<uid>`).
pub fn default_runtime_dir() -> PathBuf {
    let euid = effective_euid();
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok().filter(|raw| {
        #[cfg(unix)]
        { is_safe_xdg_dir(Path::new(raw), euid) }
        #[cfg(not(unix))]
        { let _ = (raw, euid); false }
    });
    resolve_runtime_dir(xdg.as_deref(), euid)
}

#[cfg(unix)]
pub(crate) fn is_safe_xdg_dir(path: &Path, euid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    !meta.file_type().is_symlink()
        && meta.file_type().is_dir()
        && meta.uid() == euid
        && (meta.mode() & 0o077) == 0
}

pub(crate) fn resolve_runtime_dir(xdg_runtime_dir: Option<&str>, euid: u32) -> PathBuf {
    if let Some(raw) = xdg_runtime_dir {
        if raw.starts_with('/')
            && !raw.bytes().any(|b| b == 0)
            && !raw.split('/').any(|seg| seg == ".." || seg == ".")
        {
            let trimmed = raw.trim_end_matches('/');
            return if trimmed.is_empty() {
                PathBuf::from("/new_hpw")
            } else {
                PathBuf::from(format!("{trimmed}/new_hpw"))
            };
        }
    }
    if euid == 0 {
        PathBuf::from("/run/new_hpw")
    } else {
        PathBuf::from(format!("/tmp/new_hpw-{euid}"))
    }
}
