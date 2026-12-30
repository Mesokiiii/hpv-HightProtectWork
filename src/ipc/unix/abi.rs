//! Linux Unix Domain Socket ABI constants, `struct ucred`, and musl FFI wrappers.
//!
//! Uses exclusively musl-standard `extern "C"` symbols (`getsockopt`, `chmod`,
//! `getuid`, `geteuid`, `getgid`, `umask`) under `#[cfg(target_os = "linux")]`.

pub use super::path_util::{
    default_runtime_dir, format_unix_socket_path, sanitize_session_id, validate_unix_socket_path,
};

#[cfg(target_os = "linux")]
use core::ffi::{c_char, c_int, c_void};
#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use crate::ipc::IpcError;

#[cfg(all(target_os = "linux", not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
compile_error!("Linux SOL_SOCKET/SO_PEERCRED/O_NOFOLLOW constants are only defined for x86_64 and aarch64");

/// Linux `SOL_SOCKET` level constant (x86_64 and aarch64).
pub const SOL_SOCKET: i32 = 1;
/// Linux `SO_PEERCRED` socket option (x86_64 and aarch64).
pub const SO_PEERCRED: i32 = 17;
/// Linux `O_NOFOLLOW` open flag (differs between x86_64 and aarch64).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) const O_NOFOLLOW: i32 = 0o0040_0000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(crate) const O_NOFOLLOW: i32 = 0o0010_0000;
/// Kernel `sockaddr_un.sun_path` capacity including trailing NUL byte.
pub const UNIX_PATH_MAX: usize = 108;
/// Maximum valid UTF-8 path length in bytes (excluding NUL terminator).
pub const MAX_UNIX_PATH_BYTES: usize = UNIX_PATH_MAX - 1;
/// Maximum permitted IPC session identifier length.
pub const MAX_SESSION_ID_LEN: usize = 48;
/// Default mode (`0700`) for the private IPC runtime directory.
pub const DEFAULT_DIR_MODE: u32 = 0o700;
/// Default mode (`0600`) for the listening Unix Domain Socket.
pub const DEFAULT_SOCKET_MODE: u32 = 0o600;
/// Filename prefix for version-1 `new_hpw` Unix Domain Sockets.
pub const UNIX_SOCKET_PREFIX: &str = "newhpw-v1-";
/// Filename suffix for version-1 `new_hpw` Unix Domain Sockets.
pub const UNIX_SOCKET_SUFFIX: &str = ".sock";

/// Exact 12-byte Linux `struct ucred` layout returned by `SO_PEERCRED`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[cfg(target_os = "linux")]
extern "C" {
    pub(crate) fn getsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    pub(crate) fn chmod(pathname: *const c_char, mode: u32) -> c_int;
    pub(crate) fn getuid() -> u32;
    pub(crate) fn geteuid() -> u32;
    pub(crate) fn getgid() -> u32;
    pub(crate) fn umask(mask: u32) -> u32;
}

/// Returns the calling process real user ID (`getuid`).
#[cfg(target_os = "linux")]
#[inline]
pub fn current_uid() -> u32 {
    // SAFETY: `getuid` is always safe and cannot fail.
    unsafe { getuid() }
}

/// Returns the calling process effective user ID (`geteuid`).
#[cfg(target_os = "linux")]
#[inline]
pub fn current_euid() -> u32 {
    // SAFETY: `geteuid` is always safe and cannot fail.
    unsafe { geteuid() }
}

/// Returns the calling process real group ID (`getgid`).
#[cfg(target_os = "linux")]
#[inline]
pub fn current_gid() -> u32 {
    // SAFETY: `getgid` is always safe and cannot fail.
    unsafe { getgid() }
}

/// Sets the process file creation mask and returns the previous mask (`umask`).
#[cfg(target_os = "linux")]
#[inline]
pub fn set_umask(mask: u32) -> u32 {
    // SAFETY: `umask` is always safe and cannot fail.
    unsafe { umask(mask) }
}

#[cfg(target_os = "linux")]
#[inline]
pub(crate) fn last_os_error(func: &'static str) -> IpcError {
    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
    IpcError::OsError { func, code }
}

#[cfg(target_os = "linux")]
pub(crate) fn chmod_path(path: &Path, mode: u32) -> Result<(), IpcError> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| IpcError::InvalidPipeName("NUL byte in unix socket path".into()))?;
    // SAFETY: `cpath` is a valid NUL-terminated C string.
    if unsafe { chmod(cpath.as_ptr(), mode & 0o7777) } != 0 {
        return Err(last_os_error("chmod"));
    }
    Ok(())
}

#[inline]
pub(crate) fn effective_euid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        current_euid()
    }
    #[cfg(not(target_os = "linux"))]
    {
        1000
    }
}
