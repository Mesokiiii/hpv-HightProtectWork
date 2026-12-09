//! Linux `/proc` process introspection (`VmRSS`/`VmSize`/`VmLck`/`Threads` and `/proc/<pid>/exe`).

use std::path::PathBuf;

#[cfg(not(target_os = "linux"))]
use super::errno::ENOSYS;
use super::errno::{LinuxError, EINVAL, ENOENT};

const DELETED_SUFFIX: &str = " (deleted)";

#[cfg(target_os = "linux")]
mod ffi {
    extern "C" {
        pub fn getuid() -> u32;
        pub fn getgid() -> u32;
    }
}

/// Parsed memory and thread counters from `/proc/self/status`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcMemoryStats {
    pub vm_rss_kib: u64,
    pub vm_size_kib: u64,
    pub vm_lock_kib: u64,
    pub threads: u32,
}

impl ProcMemoryStats {
    #[inline]
    pub const fn vm_rss_bytes(self) -> u64 {
        self.vm_rss_kib.saturating_mul(1024)
    }

    #[inline]
    pub const fn vm_size_bytes(self) -> u64 {
        self.vm_size_kib.saturating_mul(1024)
    }

    #[inline]
    pub const fn vm_lock_bytes(self) -> u64 {
        self.vm_lock_kib.saturating_mul(1024)
    }
}

/// Parses `VmRSS:`, `VmSize:`, `VmLck:`, and `Threads:` from `/proc/<pid>/status` text.
pub fn parse_proc_status(text: &str) -> ProcMemoryStats {
    let mut stats = ProcMemoryStats::default();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else { continue };
        let Some(token) = rest.split_ascii_whitespace().next() else { continue };
        match key {
            "VmRSS" => if let Ok(v) = token.parse::<u64>() { stats.vm_rss_kib = v; },
            "VmSize" => if let Ok(v) = token.parse::<u64>() { stats.vm_size_kib = v; },
            "VmLck" => if let Ok(v) = token.parse::<u64>() { stats.vm_lock_kib = v; },
            "Threads" => if let Ok(v) = token.parse::<u32>() { stats.threads = v; },
            _ => {}
        }
    }
    stats
}

/// Reads and parses `/proc/self/status` for the current Linux process.
pub fn read_self_memory_stats() -> Result<ProcMemoryStats, LinuxError> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/self/status")
            .map_err(|e| LinuxError::from_io_error(&e))?;
        Ok(parse_proc_status(&text))
    }
    #[cfg(not(target_os = "linux"))]
    { Err(LinuxError(ENOSYS)) }
}

/// Validates a `/proc/<pid>/exe` symlink target, rejecting empty or `" (deleted)"` binaries.
pub fn validate_exe_link_target(path: PathBuf) -> Result<PathBuf, LinuxError> {
    let lossy = path.to_string_lossy();
    if lossy.is_empty() || lossy.ends_with(DELETED_SUFFIX) {
        return Err(LinuxError(ENOENT));
    }
    Ok(path)
}

/// Resolves `/proc/<pid>/exe` via `read_link`, rejecting unlinked (`" (deleted)"`) binaries.
pub fn read_pid_exe_path(pid: u32) -> Result<PathBuf, LinuxError> {
    if pid == 0 { return Err(LinuxError(EINVAL)); }
    #[cfg(target_os = "linux")]
    {
        let target = std::fs::read_link(format!("/proc/{}/exe", pid))
            .map_err(|e| LinuxError::from_io_error(&e))?;
        validate_exe_link_target(target)
    }
    #[cfg(not(target_os = "linux"))]
    { Err(LinuxError(ENOSYS)) }
}

/// Returns the current process ID.
#[inline]
pub fn current_pid() -> u32 {
    std::process::id()
}

/// Returns the real user ID (`getuid(2)`) on Linux.
#[inline]
pub fn current_uid() -> Result<u32, LinuxError> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `getuid(2)` is always safe and cannot fail.
        Ok(unsafe { ffi::getuid() })
    }
    #[cfg(not(target_os = "linux"))]
    { Err(LinuxError(ENOSYS)) }
}

/// Returns the real group ID (`getgid(2)`) on Linux.
#[inline]
pub fn current_gid() -> Result<u32, LinuxError> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `getgid(2)` is always safe and cannot fail.
        Ok(unsafe { ffi::getgid() })
    }
    #[cfg(not(target_os = "linux"))]
    { Err(LinuxError(ENOSYS)) }
}

/// Returns `true` when running as Linux `uid == 0` (`root`).
#[inline]
pub fn is_root() -> bool {
    current_uid().map(|uid| uid == 0).unwrap_or(false)
}
