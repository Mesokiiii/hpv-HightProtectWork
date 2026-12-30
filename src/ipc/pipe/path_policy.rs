//! Strict Windows executable path normalization and allowlist policy.
//!
//! Defeats basename spoofing (`"happ.exe"`), sibling-prefix confusion (`C:\App` vs
//! `C:\AppEvil\fake.exe`), and rogue binaries in the same folder via exact canonical matching.

use crate::ipc::IpcError;

/// Default exact Windows sibling executable names authorized to connect to `hpwd`.
pub const DEFAULT_WIN_PEERS: &[&str] = &["new_hpw.exe", "hpw-tray.exe", "hpw-ui.exe"];

/// Verified identity of a connecting local IPC client process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub pid: u32,
    pub exe_path: String,
}

/// Allowlist policy restricting IPC clients to exact full executable paths or directory prefixes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedPeerPolicy {
    allowed_prefixes: Vec<String>,
    exact_only: bool,
}

impl AllowedPeerPolicy {
    /// Builds a policy allowing executables under a single absolute path prefix.
    pub fn from_prefix(prefix: impl AsRef<str>) -> Result<Self, IpcError> {
        Self::from_prefixes([prefix])
    }

    /// Builds a policy from one or more absolute drive-rooted path prefixes.
    pub fn from_prefixes<I: IntoIterator<Item = S>, S: AsRef<str>>(prefixes: I) -> Result<Self, IpcError> {
        Ok(Self { allowed_prefixes: normalize_nonempty(prefixes)?, exact_only: false })
    }

    /// Builds a strict policy matching ONLY exact canonical Windows executable paths.
    pub fn exact_paths<I: IntoIterator<Item = S>, S: AsRef<str>>(paths: I) -> Result<Self, IpcError> {
        Ok(Self { allowed_prefixes: normalize_nonempty(paths)?, exact_only: true })
    }

    /// Builds a policy scoped strictly to the directory containing the current binary.
    pub fn current_exe_dir() -> Result<Self, IpcError> {
        let exe = std::env::current_exe()
            .map_err(|e| IpcError::PeerRejected(format!("current_exe failed: {e}")))?;
        let dir = exe
            .parent()
            .ok_or_else(|| IpcError::PeerRejected("current_exe has no parent dir".into()))?;
        Self::from_prefix(dir.to_string_lossy().as_ref())
    }

    /// Builds a strict exact-path allowlist for named sibling executables in the current exe dir.
    pub fn exact_siblings(names: &[&str]) -> Result<Self, IpcError> {
        let exe = std::env::current_exe()
            .map_err(|e| IpcError::PeerRejected(format!("current_exe failed: {e}")))?;
        let dir = exe
            .parent()
            .ok_or_else(|| IpcError::PeerRejected("current_exe has no parent dir".into()))?;
        let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        Self::exact_siblings_in_dir(canon.to_string_lossy().as_ref(), names)
    }

    /// Builds a strict exact-path allowlist for `names` directly inside absolute directory `dir`.
    pub fn exact_siblings_in_dir(dir: &str, names: &[&str]) -> Result<Self, IpcError> {
        let norm_dir = normalize_win_path(dir)?;
        if names.is_empty() {
            return Err(IpcError::PeerRejected("empty peer binary allowlist".into()));
        }
        let mut allowed = Vec::with_capacity(names.len());
        for &name in names {
            validate_win_basename(name)?;
            let joined = if norm_dir.ends_with('\\') {
                format!("{norm_dir}{name}")
            } else {
                format!("{norm_dir}\\{name}")
            };
            #[cfg(windows)]
            let resolved = std::fs::canonicalize(&joined)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or(joined);
            #[cfg(not(windows))]
            let resolved = joined;
            allowed.push(normalize_win_path(&resolved)?);
        }
        Ok(Self { allowed_prefixes: allowed, exact_only: true })
    }

    /// Verifies that `exe_path` satisfies this allowlist policy.
    pub fn verify_path(&self, exe_path: &str) -> Result<(), IpcError> {
        let norm_exe = normalize_win_path(exe_path)?;
        for entry in &self.allowed_prefixes {
            let ok = if self.exact_only { norm_exe == *entry } else { path_matches_prefix(&norm_exe, entry) };
            if ok { return Ok(()); }
        }
        Err(IpcError::PeerRejected(format!("executable path '{exe_path}' is outside allowed peer policy")))
    }
}

/// Normalizes a Windows absolute path to lowercase backslash form, rejecting
/// basename-only paths, UNC network paths, NUL bytes, and `..` traversal.
pub fn normalize_win_path(raw: &str) -> Result<String, IpcError> {
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20) {
        return Err(IpcError::PeerRejected("empty or control-char path".into()));
    }
    let stripped = raw.strip_prefix(r"\\?\").or_else(|| raw.strip_prefix(r"\??\")).unwrap_or(raw);
    let mut norm = stripped.replace('/', "\\").to_ascii_lowercase();
    let b = norm.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return Err(IpcError::PeerRejected(format!("path '{raw}' must be an absolute drive-rooted path")));
    }
    if b[2..].contains(&b':') {
        return Err(IpcError::PeerRejected("alternate data stream ':' rejected".into()));
    }
    while norm.len() > 3 && norm.ends_with('\\') { norm.pop(); }
    if norm[3..].split('\\').any(|c| c == ".." || c == "." || c.ends_with('.') || c.ends_with(' ')) {
        return Err(IpcError::PeerRejected("path traversal or trailing dot/space rejected".into()));
    }
    Ok(norm)
}

fn normalize_nonempty<I: IntoIterator<Item = S>, S: AsRef<str>>(paths: I) -> Result<Vec<String>, IpcError> {
    let mut norm = Vec::new();
    for p in paths { norm.push(normalize_win_path(p.as_ref())?); }
    if norm.is_empty() { return Err(IpcError::PeerRejected("empty peer allowlist".into())); }
    Ok(norm)
}

fn validate_win_basename(name: &str) -> Result<(), IpcError> {
    let bad = name.is_empty() || name == "." || name == ".." || name.ends_with('.') || name.ends_with(' ')
        || name.bytes().any(|b| b < 0x20 || b == b'\\' || b == b'/' || b == b':');
    if bad { return Err(IpcError::PeerRejected(format!("invalid peer executable name '{name}'"))); }
    Ok(())
}

#[inline]
fn path_matches_prefix(norm_exe: &str, norm_prefix: &str) -> bool {
    norm_exe == norm_prefix
        || (norm_exe.starts_with(norm_prefix)
            && (norm_prefix.ends_with('\\') || norm_exe.as_bytes().get(norm_prefix.len()) == Some(&b'\\')))
}
