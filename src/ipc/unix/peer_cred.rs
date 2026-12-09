//! Kernel `SO_PEERCRED` + `/proc/<pid>/exe` peer credential verification policy.
//!
//! Enforces strict UID allowlists and canonicalized exact executable paths (or directory
//! boundaries), rejecting `(deleted)` binaries, traversal, sibling-prefix, and symlinks.

use std::path::{Path, PathBuf};

use crate::ipc::IpcError;

use super::abi::effective_euid;
use super::peer_path::{
    current_exe_parent, path_matches_exact, path_within_dir, resolve_exact_siblings, resolve_path,
};

pub use super::peer_path::DELETED_EXE_SUFFIX;

/// Default exact Linux sibling executable names authorized to connect to `hpwd`.
pub const DEFAULT_LINUX_PEERS: &[&str] = &["new_hpw", "hpw-tray", "hpw-ui"];

#[cfg(target_os = "linux")]
use super::abi::{getsockopt, last_os_error, UCred, SOL_SOCKET, SO_PEERCRED};
#[cfg(target_os = "linux")]
use super::peer_path::read_proc_exe;

/// Kernel-verified identity of a local Unix Domain Socket peer process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixPeerInfo {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub exe_path: Option<PathBuf>,
}

/// Allowlist policy restricting UDS peers by UID and canonical executable path/directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixPeerPolicy {
    pub allowed_uids: Vec<u32>,
    pub allowed_exe_dirs: Vec<PathBuf>,
    pub allowed_exact_exes: Vec<PathBuf>,
    pub require_exe_match: bool,
}

impl UnixPeerPolicy {
    /// Returns the hardened default UID allowlist (`[current_euid, 0]`, deduplicated).
    pub fn default_allowed_uids() -> Vec<u32> {
        let euid = effective_euid();
        if euid == 0 { vec![0] } else { vec![euid, 0] }
    }

    /// Builds a validated policy with explicit UID allowlist and executable directory list.
    pub fn new(
        allowed_uids: Vec<u32>,
        allowed_exe_dirs: Vec<PathBuf>,
        require_exe_match: bool,
    ) -> Result<Self, IpcError> {
        if allowed_uids.is_empty() {
            return Err(IpcError::PeerRejected("empty allowed_uids policy".into()));
        }
        let mut canon_dirs = Vec::with_capacity(allowed_exe_dirs.len());
        for dir in allowed_exe_dirs {
            canon_dirs.push(PathBuf::from(resolve_path(&dir)?));
        }
        if require_exe_match && canon_dirs.is_empty() {
            return Err(IpcError::PeerRejected("empty allowed_exe_dirs policy".into()));
        }
        Ok(Self { allowed_uids, allowed_exe_dirs: canon_dirs, allowed_exact_exes: Vec::new(), require_exe_match })
    }

    /// Builds a policy scoped to `[current_euid, 0]` and the current executable's directory.
    pub fn current_exe_dir() -> Result<Self, IpcError> {
        Self::new(Self::default_allowed_uids(), vec![current_exe_parent()?], true)
    }

    /// Builds an exact canonical executable allowlist for sibling binaries in the current exe dir.
    pub fn exact_siblings(names: &[&str]) -> Result<Self, IpcError> {
        let dir = current_exe_parent()?;
        Self::exact_siblings_in_dir(Self::default_allowed_uids(), &dir, names)
    }

    /// Builds an exact canonical executable allowlist for `names` directly inside `dir`.
    pub fn exact_siblings_in_dir(
        allowed_uids: Vec<u32>,
        dir: &Path,
        names: &[&str],
    ) -> Result<Self, IpcError> {
        if allowed_uids.is_empty() {
            return Err(IpcError::PeerRejected("empty allowed_uids policy".into()));
        }
        let exact = resolve_exact_siblings(dir, names)?;
        Ok(Self { allowed_uids, allowed_exe_dirs: Vec::new(), allowed_exact_exes: exact, require_exe_match: true })
    }

    /// Verifies `peer` against UID and executable allowlist rules (pure and cross-platform).
    pub fn verify_peer(&self, peer: &UnixPeerInfo) -> Result<(), IpcError> {
        if peer.pid == 0 {
            return Err(IpcError::PeerRejected("invalid peer pid 0".into()));
        }
        if self.allowed_uids.is_empty() || !self.allowed_uids.contains(&peer.uid) {
            return Err(IpcError::PeerRejected(format!("peer uid {} is not in allowed_uids", peer.uid)));
        }
        if !self.require_exe_match { return Ok(()); }
        if self.allowed_exact_exes.is_empty() && self.allowed_exe_dirs.is_empty() {
            return Err(IpcError::PeerRejected("empty executable allowlist policy".into()));
        }
        let exe = peer.exe_path.as_ref()
            .ok_or_else(|| IpcError::PeerRejected("missing peer executable path".into()))?;
        let norm_exe = resolve_path(exe)?;
        if !self.allowed_exact_exes.is_empty() && path_matches_exact(&norm_exe, &self.allowed_exact_exes)? {
            return Ok(());
        }
        for dir in &self.allowed_exe_dirs {
            if path_within_dir(&norm_exe, &resolve_path(dir)?) { return Ok(()); }
        }
        Err(IpcError::PeerRejected(format!("peer executable '{}' is outside allowed peer policy", exe.display())))
    }
}

/// Queries kernel `SO_PEERCRED` and `/proc/<pid>/exe` for a connected Unix socket FD.
#[cfg(target_os = "linux")]
pub fn query_peer_credentials(raw_fd: i32) -> Result<UnixPeerInfo, IpcError> {
    if raw_fd < 0 {
        return Err(IpcError::PeerRejected("negative socket fd".into()));
    }
    let mut ucred = UCred::default();
    let mut len = core::mem::size_of::<UCred>() as u32;
    // SAFETY: `ucred` is a 12-byte `#[repr(C)]` `struct ucred`; `len` holds its exact size.
    let rc = unsafe {
        getsockopt(raw_fd, SOL_SOCKET, SO_PEERCRED, (&mut ucred as *mut UCred).cast(), &mut len)
    };
    if rc != 0 {
        return Err(last_os_error("getsockopt(SO_PEERCRED)"));
    }
    if (len as usize) != core::mem::size_of::<UCred>() || ucred.pid <= 0 {
        return Err(IpcError::PeerRejected(format!("invalid SO_PEERCRED reply (len={len}, pid={})", ucred.pid)));
    }
    let pid = ucred.pid as u32;
    Ok(UnixPeerInfo { pid, uid: ucred.uid, gid: ucred.gid, exe_path: read_proc_exe(pid)? })
}
