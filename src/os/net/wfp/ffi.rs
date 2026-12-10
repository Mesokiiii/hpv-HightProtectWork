//! Dynamic `fwpuclnt.dll` loader (`LoadLibraryExW` with `LOAD_LIBRARY_SEARCH_SYSTEM32`).
//!
//! Loading `fwpuclnt.dll` dynamically prevents static import failures on stripped Windows
//! environments while defending against DLL search-order hijacking.

#![allow(non_camel_case_types, non_snake_case)]

#[cfg(windows)]
use core::mem;
use core::ptr;

pub use super::guids::*;
pub use super::types::*;

use crate::os::net::{OsNetError, OsNetResult};
#[cfg(windows)]
use crate::os::win32::ffi::constants::LOAD_LIBRARY_SEARCH_SYSTEM32;
#[cfg(windows)]
use crate::os::win32::ffi::kernel32::{FreeLibrary, GetProcAddress, LoadLibraryExW};
#[cfg(windows)]
use crate::os::win32::ffi::types::to_wide_null;
use crate::os::win32::ffi::types::{DWORD, HANDLE, HMODULE, LPCWSTR, LPVOID};

pub type FwpmEngineOpen0Fn = unsafe extern "system" fn(
    serverName: LPCWSTR,
    authnService: u32,
    authIdentity: LPVOID,
    session: *const FWPM_SESSION0,
    engineHandle: *mut HANDLE,
) -> DWORD;

pub type FwpmEngineClose0Fn = unsafe extern "system" fn(engineHandle: HANDLE) -> DWORD;

pub type FwpmSubLayerAdd0Fn = unsafe extern "system" fn(
    engineHandle: HANDLE,
    subLayer: *const FWPM_SUBLAYER0,
    sd: LPVOID,
) -> DWORD;

pub type FwpmFilterAdd0Fn = unsafe extern "system" fn(
    engineHandle: HANDLE,
    filter: *const FWPM_FILTER0,
    sd: LPVOID,
    id: *mut u64,
) -> DWORD;

pub type FwpmFilterDeleteById0Fn =
    unsafe extern "system" fn(engineHandle: HANDLE, id: u64) -> DWORD;

pub type FwpmTransactionBegin0Fn =
    unsafe extern "system" fn(engineHandle: HANDLE, flags: u32) -> DWORD;

pub type FwpmTransactionCommit0Fn = unsafe extern "system" fn(engineHandle: HANDLE) -> DWORD;

pub type FwpmTransactionAbort0Fn = unsafe extern "system" fn(engineHandle: HANDLE) -> DWORD;

pub type FwpmGetAppIdFromFileName0Fn = unsafe extern "system" fn(
    fileName: LPCWSTR,
    appId: *mut *mut FWP_BYTE_BLOB,
) -> DWORD;

pub type FwpmFreeMemory0Fn = unsafe extern "system" fn(p: *mut LPVOID);

/// Dynamically resolved `fwpuclnt.dll` function dispatch table with RAII `FreeLibrary`.
pub struct FwpuclntApi {
    module: HMODULE,
    pub FwpmEngineOpen0: FwpmEngineOpen0Fn,
    pub FwpmEngineClose0: FwpmEngineClose0Fn,
    pub FwpmSubLayerAdd0: FwpmSubLayerAdd0Fn,
    pub FwpmFilterAdd0: FwpmFilterAdd0Fn,
    pub FwpmFilterDeleteById0: FwpmFilterDeleteById0Fn,
    pub FwpmTransactionBegin0: FwpmTransactionBegin0Fn,
    pub FwpmTransactionCommit0: FwpmTransactionCommit0Fn,
    pub FwpmTransactionAbort0: FwpmTransactionAbort0Fn,
    pub FwpmGetAppIdFromFileName0: FwpmGetAppIdFromFileName0Fn,
    pub FwpmFreeMemory0: FwpmFreeMemory0Fn,
}

// SAFETY: Exported Win32 DLL code addresses are process-global and thread-safe.
unsafe impl Send for FwpuclntApi {}
unsafe impl Sync for FwpuclntApi {}

#[cfg(windows)]
unsafe fn load_sym<T: Copy>(module: HMODULE, name_nul: &'static [u8]) -> OsNetResult<T> {
    let raw = GetProcAddress(module, name_nul.as_ptr());
    if raw.is_null() {
        return Err(OsNetError::LibraryUnavailable("fwpuclnt.dll symbol missing"));
    }
    Ok(mem::transmute_copy(&raw))
}

impl FwpuclntApi {
    /// Loads `fwpuclnt.dll` strictly from `System32` and resolves all required WFP entry points.
    #[cfg(windows)]
    pub fn load() -> OsNetResult<Self> {
        let dll = to_wide_null("fwpuclnt.dll");
        // SAFETY: NUL-terminated DLL name; `LOAD_LIBRARY_SEARCH_SYSTEM32` prevents DLL planting.
        let module = unsafe { LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(OsNetError::LibraryUnavailable("fwpuclnt.dll"));
        }
        let resolved = unsafe {
            (|| -> OsNetResult<Self> {
                Ok(Self {
                    module,
                    FwpmEngineOpen0: load_sym(module, b"FwpmEngineOpen0\0")?,
                    FwpmEngineClose0: load_sym(module, b"FwpmEngineClose0\0")?,
                    FwpmSubLayerAdd0: load_sym(module, b"FwpmSubLayerAdd0\0")?,
                    FwpmFilterAdd0: load_sym(module, b"FwpmFilterAdd0\0")?,
                    FwpmFilterDeleteById0: load_sym(module, b"FwpmFilterDeleteById0\0")?,
                    FwpmTransactionBegin0: load_sym(module, b"FwpmTransactionBegin0\0")?,
                    FwpmTransactionCommit0: load_sym(module, b"FwpmTransactionCommit0\0")?,
                    FwpmTransactionAbort0: load_sym(module, b"FwpmTransactionAbort0\0")?,
                    FwpmGetAppIdFromFileName0: load_sym(module, b"FwpmGetAppIdFromFileName0\0")?,
                    FwpmFreeMemory0: load_sym(module, b"FwpmFreeMemory0\0")?,
                })
            })()
        };
        if resolved.is_err() {
            // SAFETY: `module` is non-null and owned by this failed initialization path.
            unsafe { let _ = FreeLibrary(module); }
        }
        resolved
    }

    /// Non-Windows stub returning `UnsupportedPlatform`.
    #[cfg(not(windows))]
    pub fn load() -> OsNetResult<Self> {
        Err(OsNetError::UnsupportedPlatform)
    }
}

impl Drop for FwpuclntApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            #[cfg(windows)]
            // SAFETY: `self.module` was returned by `LoadLibraryExW` and is freed once here.
            unsafe { let _ = FreeLibrary(self.module); }
            self.module = ptr::null_mut();
        }
    }
}
