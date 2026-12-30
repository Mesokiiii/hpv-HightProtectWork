//! Core Win32 primitive type aliases, sentinel constants, and UTF-16 helpers.

#![allow(non_camel_case_types, non_snake_case)]

use core::ffi::c_void;

pub use super::structs::{GUID, OVERLAPPED, OVERLAPPED_ENTRY, SECURITY_ATTRIBUTES};

pub type HANDLE = *mut c_void;
pub type HWND = *mut c_void;
pub type HMODULE = *mut c_void;
pub type HINSTANCE = *mut c_void;
pub type HICON = *mut c_void;
pub type HCURSOR = *mut c_void;
pub type HBRUSH = *mut c_void;
pub type HMENU = *mut c_void;
pub type HDC = *mut c_void;
pub type HLOCAL = *mut c_void;
pub type HKEY = *mut c_void;
pub type HGDIOBJ = *mut c_void;
pub type HFONT = *mut c_void;

pub type BOOL = i32;
pub type DWORD = u32;
pub type ULONG = u32;
pub type UINT = u32;
pub type WORD = u16;
pub type ATOM = u16;
pub type NTSTATUS = i32;
pub type LSTATUS = i32;
pub type COLORREF = u32;

pub type LRESULT = isize;
pub type WPARAM = usize;
pub type LPARAM = isize;
pub type ULONG_PTR = usize;

pub type LPVOID = *mut c_void;
pub type LPCVOID = *const c_void;
pub type LPWSTR = *mut u16;
pub type LPCWSTR = *const u16;
pub type LPSTR = *mut u8;
pub type LPCSTR = *const u8;

pub const FALSE: BOOL = 0;
pub const TRUE: BOOL = 1;
pub const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;

/// Packs 8-bit R/G/B channels into a Win32 `COLORREF` (`0x00BBGGRR`).
#[inline]
pub const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

/// Encodes a UTF-8 `&str` into a NUL-terminated UTF-16 `Vec<u16>` for Win32 `*W` APIs.
#[inline]
pub fn to_wide_null(s: &str) -> Vec<u16> {
    let mut wide = Vec::with_capacity(s.len().saturating_add(1));
    wide.extend(s.encode_utf16());
    wide.push(0);
    wide
}

/// Encodes a UTF-8 `&str` into NUL-terminated UTF-16, rejecting embedded `'\0'` bytes.
#[inline]
pub fn try_to_wide_null(s: &str) -> Result<Vec<u16>, crate::os::win32::Win32Error> {
    if s.as_bytes().contains(&0) {
        return Err(crate::os::win32::Win32Error::from_code(
            super::constants::ERROR_INVALID_PARAMETER,
        ));
    }
    Ok(to_wide_null(s))
}

/// Decodes a UTF-16 buffer up to the first NUL terminator (or slice end) into a `String`.
#[inline]
pub fn from_wide_null(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}
