//! Canonical executable path resolution, `/proc/<pid>/exe` read, and boundary checks.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::ipc::IpcError;

/// Suffix appended by the Linux kernel to `/proc/<pid>/exe` for unlinked binaries.
pub const DELETED_EXE_SUFFIX: &str = " (deleted)";

/// Reads `/proc/<pid>/exe`, rejecting `(deleted)` or non-absolute paths immediately.
/// Returns `Ok(None)` if `/proc/<pid>/exe` is unreadable (enforced later by `require_exe_match`).
#[cfg(target_os = "linux")]
pub(crate) fn read_proc_exe(pid: u32) -> Result<Option<PathBuf>, IpcError> {
    let link = format!("/proc/{pid}/exe");
    match std::fs::read_link(&link) {
        Ok(target) => {
            let s = target.to_str().ok_or_else(|| {
                IpcError::PeerRejected(format!("{link} target is not valid UTF-8"))
            })?;
            if s.ends_with(DELETED_EXE_SUFFIX) {
                return Err(IpcError::PeerRejected(format!(
                    "peer pid {pid} runs deleted binary '{s}'"
                )));
            }
            if !s.starts_with('/') {
                return Err(IpcError::PeerRejected(format!(
                    "peer pid {pid} exe '{s}' is not absolute"
                )));
            }
            Ok(Some(target))
        }
        Err(_) => Ok(None),
    }
}

/// Validates `path`, canonicalizing existing filesystem entries (blocking symlink escapes)
/// while keeping lexical verification available for synthetic cross-platform tests.
pub(crate) fn resolve_path(path: &Path) -> Result<String, IpcError> {
    let raw = path
        .to_str()
        .ok_or_else(|| IpcError::PeerRejected("non-UTF-8 path rejected".into()))?;
    let lexical = normalize_path_str(raw)?;
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            let canon = std::fs::canonicalize(path).map_err(|e| {
                IpcError::PeerRejected(format!("canonicalize '{}' failed: {e}", path.display()))
            })?;
            let s = canon
                .to_str()
                .ok_or_else(|| IpcError::PeerRejected("non-UTF-8 canonical path".into()))?;
            normalize_path_str(s)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(lexical),
        Err(e) => Err(IpcError::PeerRejected(format!(
            "metadata check failed for '{}': {e}",
            path.display()
        ))),
    }
}

fn normalize_path_str(raw: &str) -> Result<String, IpcError> {
    if raw.is_empty() || raw.bytes().any(|b| b == 0) {
        return Err(IpcError::PeerRejected("empty or NUL executable path".into()));
    }
    if raw.ends_with(DELETED_EXE_SUFFIX) {
        return Err(IpcError::PeerRejected(format!(
            "deleted executable '{raw}' rejected"
        )));
    }
    #[cfg(windows)]
    let mut norm = raw.strip_prefix(r"\\?\").unwrap_or(raw).replace('\\', "/");
    #[cfg(not(windows))]
    let mut norm = raw.to_string();

    if !norm.starts_with('/') && !Path::new(&norm).is_absolute() {
        return Err(IpcError::PeerRejected(format!("path '{raw}' must be absolute")));
    }
    if norm.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(IpcError::PeerRejected(format!(
            "traversal in path '{raw}' rejected"
        )));
    }
    while norm.len() > 1 && norm.ends_with('/') {
        norm.pop();
    }
    Ok(norm)
}

/// Checks that `norm_exe` resides strictly inside `norm_dir` at a `/` path boundary.
#[inline]
pub(crate) fn path_within_dir(norm_exe: &str, norm_dir: &str) -> bool {
    if norm_dir == "/" {
        return norm_exe.starts_with('/') && norm_exe.len() > 1;
    }
    norm_exe.len() > norm_dir.len()
        && norm_exe.starts_with(norm_dir)
        && norm_exe.as_bytes()[norm_dir.len()] == b'/'
}

/// Resolves exact canonical sibling executable paths `<dir>/<name>` rejecting traversal.
pub(crate) fn resolve_exact_siblings(dir: &Path, names: &[&str]) -> Result<Vec<PathBuf>, IpcError> {
    if names.is_empty() {
        return Err(IpcError::PeerRejected("empty peer binary allowlist".into()));
    }
    let base = resolve_path(dir)?;
    let mut out = Vec::with_capacity(names.len());
    for &name in names {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.bytes().any(|b| b == 0 || b == b'/' || b == b'\\')
        {
            return Err(IpcError::PeerRejected(format!("invalid peer executable name '{name}'")));
        }
        let joined = if base == "/" {
            format!("/{name}")
        } else {
            format!("{base}/{name}")
        };
        let resolved = resolve_path(Path::new(&joined))?;
        out.push(PathBuf::from(resolved));
    }
    Ok(out)
}

/// Returns `true` iff `norm_exe` exactly matches one canonical path in `allowed_exes`.
pub(crate) fn path_matches_exact(norm_exe: &str, allowed_exes: &[PathBuf]) -> Result<bool, IpcError> {
    for allowed in allowed_exes {
        if norm_exe == resolve_path(allowed)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns the canonicalized parent directory of the running executable.
pub(crate) fn current_exe_parent() -> Result<PathBuf, IpcError> {
    let exe = std::env::current_exe()
        .map_err(|e| IpcError::PeerRejected(format!("current_exe failed: {e}")))?;
    let dir = exe
        .parent()
        .ok_or_else(|| IpcError::PeerRejected("current_exe has no parent dir".into()))?;
    Ok(std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()))
}
