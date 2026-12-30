//! Raw `wininet.dll` FFI types, constants, and `extern "system"` bindings (`wininet.h`).

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

#[cfg(windows)]
use crate::os::win32::ffi::types::{BOOL, LPVOID};
use crate::os::win32::ffi::types::{DWORD, LPWSTR};

// WinINet Option Codes (`wininet.h`)
pub const INTERNET_OPTION_REFRESH: DWORD = 37;
pub const INTERNET_OPTION_SETTINGS_CHANGED: DWORD = 39;
pub const INTERNET_OPTION_PER_CONNECTION_OPTION: DWORD = 75;

// Per-Connection Option Identifiers
pub const INTERNET_PER_CONN_FLAGS: DWORD = 1;
pub const INTERNET_PER_CONN_PROXY_SERVER: DWORD = 2;
pub const INTERNET_PER_CONN_PROXY_BYPASS: DWORD = 3;
pub const INTERNET_PER_CONN_AUTOCONFIG_URL: DWORD = 4;

// Per-Connection Proxy Type Flags
pub const PROXY_TYPE_DIRECT: DWORD = 0x0000_0001;
pub const PROXY_TYPE_PROXY: DWORD = 0x0000_0002;
pub const PROXY_TYPE_AUTO_PROXY_URL: DWORD = 0x0000_0004;
pub const PROXY_TYPE_AUTO_DETECT: DWORD = 0x0000_0008;

/// Win32 `FILETIME` struct embedded inside `INTERNET_PER_CONN_OPTIONW`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FILETIME {
    pub dwLowDateTime: DWORD,
    pub dwHighDateTime: DWORD,
}

/// Value union inside `INTERNET_PER_CONN_OPTIONW`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union INTERNET_PER_CONN_OPTIONW_VALUE {
    pub dwValue: DWORD,
    pub pszValue: LPWSTR,
    pub ftValue: FILETIME,
}

/// Win32 `INTERNET_PER_CONN_OPTIONW` entry (`wininet.h`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct INTERNET_PER_CONN_OPTIONW {
    pub dwOption: DWORD,
    pub Value: INTERNET_PER_CONN_OPTIONW_VALUE,
}

impl INTERNET_PER_CONN_OPTIONW {
    #[inline]
    pub const fn dword(dwOption: DWORD, dwValue: DWORD) -> Self {
        Self { dwOption, Value: INTERNET_PER_CONN_OPTIONW_VALUE { dwValue } }
    }

    #[inline]
    pub const fn wide_ptr(dwOption: DWORD, pszValue: LPWSTR) -> Self {
        Self { dwOption, Value: INTERNET_PER_CONN_OPTIONW_VALUE { pszValue } }
    }
}

/// Win32 `INTERNET_PER_CONN_OPTION_LISTW` batch descriptor (`wininet.h`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct INTERNET_PER_CONN_OPTION_LISTW {
    pub dwSize: DWORD,
    pub pszConnection: LPWSTR,
    pub dwOptionCount: DWORD,
    pub dwOptionError: DWORD,
    pub pOptions: *mut INTERNET_PER_CONN_OPTIONW,
}

#[cfg(windows)]
#[link(name = "wininet")]
extern "system" {
    pub fn InternetSetOptionW(
        hInternet: LPVOID,
        dwOption: DWORD,
        lpBuffer: LPVOID,
        dwBufferLength: DWORD,
    ) -> BOOL;
    pub fn InternetQueryOptionW(
        hInternet: LPVOID,
        dwOption: DWORD,
        lpBuffer: LPVOID,
        lpdwBufferLength: *mut DWORD,
    ) -> BOOL;
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    pub(crate) fn GlobalFree(hMem: LPVOID) -> LPVOID;
    pub(crate) fn GlobalSize(hMem: LPVOID) -> usize;
}
