//! Raw `advapi32.dll` security descriptor (SDDL) and process token FFI bindings.

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

use core::ptr;

pub use super::kernel32::LocalFree;
pub use super::registry::*;
#[cfg(windows)]
use super::types::try_to_wide_null;
use super::types::{
    BOOL, DWORD, HANDLE, LPCWSTR, LPVOID, LPWSTR, SECURITY_ATTRIBUTES, ULONG,
};
#[cfg(windows)]
use crate::os::win32::Win32Error;

pub const SDDL_REVISION_1: DWORD = 1;
pub const TOKEN_QUERY: DWORD = 0x0008;
pub const TOKEN_USER_CLASS: u32 = 1;
pub const TOKEN_ELEVATION_CLASS: u32 = 20;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SID_AND_ATTRIBUTES {
    pub Sid: LPVOID,
    pub Attributes: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TOKEN_USER {
    pub User: SID_AND_ATTRIBUTES,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TOKEN_ELEVATION {
    pub TokenIsElevated: DWORD,
}

#[cfg_attr(windows, link(name = "advapi32"))]
extern "system" {
    pub fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        StringSecurityDescriptor: LPCWSTR,
        StringSDRevision: DWORD,
        SecurityDescriptor: *mut LPVOID,
        SecurityDescriptorSize: *mut ULONG,
    ) -> BOOL;
    pub fn ConvertSidToStringSidW(Sid: LPVOID, StringSid: *mut LPWSTR) -> BOOL;
    pub fn OpenProcessToken(
        ProcessHandle: HANDLE,
        DesiredAccess: DWORD,
        TokenHandle: *mut HANDLE,
    ) -> BOOL;
    pub fn GetTokenInformation(
        TokenHandle: HANDLE,
        TokenInformationClass: u32,
        TokenInformation: LPVOID,
        TokenInformationLength: DWORD,
        ReturnLength: *mut DWORD,
    ) -> BOOL;
}

/// Safe RAII owner of a `LocalAlloc`-allocated Win32 `PSECURITY_DESCRIPTOR`.
/// Releases memory via `LocalFree` on `Drop`.
pub struct SecurityDescriptor {
    ptr: LPVOID,
    size: ULONG,
}

// SAFETY: Self-relative security descriptors are immutable byte blobs safe to move across threads.
unsafe impl Send for SecurityDescriptor {}
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    /// Parses an SDDL string (e.g. `"D:P(A;;GA;;;OW)(A;;GA;;;SY)"`) into a security descriptor.
    #[cfg(windows)]
    pub fn from_sddl(sddl: &str) -> Result<Self, Win32Error> {
        let wide = try_to_wide_null(sddl)?;
        let mut sd_ptr: LPVOID = ptr::null_mut();
        let mut sd_size: ULONG = 0;
        // SAFETY: `wide` is NUL-terminated UTF-16; output pointers are valid stack locations.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                &mut sd_size,
            )
        };
        if ok == 0 || sd_ptr.is_null() {
            return Err(Win32Error::last_error());
        }
        Ok(Self { ptr: sd_ptr, size: sd_size })
    }

    /// Returns the raw `PSECURITY_DESCRIPTOR` pointer.
    #[inline]
    pub const fn as_ptr(&self) -> LPVOID {
        self.ptr
    }

    /// Returns the byte length reported by Windows for this security descriptor.
    #[inline]
    pub const fn size(&self) -> usize {
        self.size as usize
    }

    /// Builds a `SECURITY_ATTRIBUTES` borrowing this descriptor (must not outlive `&self`).
    #[inline]
    pub const fn security_attributes(&self, inherit_handle: bool) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES::new(self.ptr, inherit_handle)
    }
}

impl Drop for SecurityDescriptor {
    #[inline]
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            #[cfg(windows)]
            // SAFETY: `self.ptr` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                let _ = LocalFree(self.ptr);
            }
            self.ptr = ptr::null_mut();
        }
    }
}
