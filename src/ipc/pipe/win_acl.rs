//! Win32 Named Pipe path formatting and per-session SDDL security descriptors.

use crate::ipc::IpcError;

#[cfg(windows)]
use core::ptr;
#[cfg(windows)]
use crate::os::win32::ffi::advapi32::{
    ConvertSidToStringSidW, GetTokenInformation, LocalFree, OpenProcessToken, SecurityDescriptor,
    TOKEN_QUERY, TOKEN_USER, TOKEN_USER_CLASS,
};
#[cfg(windows)]
use crate::os::win32::ffi::kernel32::{GetCurrentProcess, OwnedHandle};
#[cfg(windows)]
use crate::os::win32::ffi::types::{from_wide_null, DWORD, HANDLE, HLOCAL, LPWSTR};
#[cfg(windows)]
use crate::os::win32::Win32Error;

/// Prefix for all `new_hpw` version-1 Windows Named Pipes.
pub const PIPE_PREFIX: &str = r"\\.\pipe\newhpw-v1-";

/// Validates `session_id` (`1..=64` ASCII `[A-Za-z0-9_-]`) and returns
/// `\\.\pipe\newhpw-v1-<session_id>`.
pub fn format_pipe_name(session_id: &str) -> Result<String, IpcError> {
    if session_id.is_empty() || session_id.len() > 64 {
        return Err(IpcError::InvalidPipeName(
            "session_id length must be 1..=64".into(),
        ));
    }
    if !session_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(IpcError::InvalidPipeName(
            "session_id must contain only ASCII [A-Za-z0-9_-]".into(),
        ));
    }
    Ok(format!("{PIPE_PREFIX}{session_id}"))
}

/// Minimal Named Pipe client/user R/W access mask:
/// `FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_EA | FILE_WRITE_EA |
/// FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE`
/// (excludes `FILE_CREATE_PIPE_INSTANCE`, `WRITE_DAC`, `WRITE_OWNER`, and `DELETE`).
#[cfg(windows)]
pub const PIPE_USER_ACCESS_MASK: DWORD = 0x0012_019B;

/// Builds a strict per-session protected SDDL string (`SY`=`GA`, user=`0x0012019B`, `ML=ME NWNR`).
#[cfg(windows)]
pub fn build_per_session_sddl() -> Result<String, IpcError> {
    let sid = current_user_sid_string()?;
    Ok(format!("D:P(A;;GA;;;SY)(A;;0x{PIPE_USER_ACCESS_MASK:08X};;;{sid})S:(ML;;NWNR;;;ME)"))
}

/// Constructs a Win32 [`SecurityDescriptor`] from [`build_per_session_sddl`].
#[cfg(windows)]
pub fn build_pipe_security_descriptor() -> Result<SecurityDescriptor, IpcError> {
    sd_from_sddl(&build_per_session_sddl()?)
}

/// Owner-only file SD (`R/W/APPEND/EA/ATTR/DELETE/READ_CONTROL/SYNCHRONIZE`, no `WRITE_DAC`/`WRITE_OWNER`).
#[cfg(windows)]
pub(crate) fn build_key_security_descriptor() -> Result<SecurityDescriptor, IpcError> {
    let sid = current_user_sid_string()?;
    sd_from_sddl(&format!("D:P(A;;GA;;;SY)(A;;0x0013019F;;;{sid})S:(ML;;NWNR;;;ME)"))
}

#[cfg(windows)]
fn sd_from_sddl(sddl: &str) -> Result<SecurityDescriptor, IpcError> {
    SecurityDescriptor::from_sddl(sddl).map_err(|e| IpcError::OsError {
        func: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        code: e.code(),
    })
}

#[cfg(windows)]
fn current_user_sid_string() -> Result<String, IpcError> {
    let mut raw_tok: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `raw_tok` receives an owned token.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_tok) } == 0 {
        return Err(os_err("OpenProcessToken"));
    }
    // SAFETY: `raw_tok` was freshly opened by `OpenProcessToken`.
    let token = unsafe {
        OwnedHandle::from_raw_or_last_err(raw_tok)
            .map_err(|e| IpcError::OsError { func: "OpenProcessToken", code: e.code() })?
    };
    let mut needed: DWORD = 0;
    // SAFETY: Query exact byte size required for `TOKEN_USER`.
    unsafe { let _ = GetTokenInformation(token.as_raw(), TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed); }
    if (needed as usize) < core::mem::size_of::<TOKEN_USER>() {
        return Err(os_err("GetTokenInformation"));
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` has `needed` bytes and receives `TOKEN_USER`.
    if unsafe { GetTokenInformation(token.as_raw(), TOKEN_USER_CLASS, buf.as_mut_ptr().cast(), needed, &mut needed) } == 0 {
        return Err(os_err("GetTokenInformation"));
    }
    // SAFETY: `buf` was initialized by `GetTokenInformation(TokenUser)` (>= size_of::<TOKEN_USER>()).
    let sid_ptr = unsafe { ptr::read_unaligned(buf.as_ptr() as *const TOKEN_USER).User.Sid };
    let mut wide_sid: LPWSTR = ptr::null_mut();
    // SAFETY: `sid_ptr` points inside `buf`; `wide_sid` is freed with `LocalFree` below.
    if unsafe { ConvertSidToStringSidW(sid_ptr, &mut wide_sid) } == 0 || wide_sid.is_null() {
        return Err(os_err("ConvertSidToStringSidW"));
    }
    // SAFETY: `wide_sid` is NUL-terminated UTF-16 allocated by `ConvertSidToStringSidW`.
    let sid_str = unsafe {
        let mut len = 0usize;
        while *wide_sid.add(len) != 0 { len += 1; }
        let s = from_wide_null(core::slice::from_raw_parts(wide_sid, len));
        let _ = LocalFree(wide_sid as HLOCAL);
        s
    };
    Ok(sid_str)
}

#[cfg(windows)]
#[inline]
fn os_err(func: &'static str) -> IpcError {
    IpcError::OsError {
        func,
        code: Win32Error::last_error().code(),
    }
}
