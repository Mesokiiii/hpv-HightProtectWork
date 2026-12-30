//! Dynamic Authenticode verification via `wintrust.dll` (`WinVerifyTrust`).

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

#[cfg(windows)]
use core::mem::{size_of, transmute};
#[cfg(windows)]
use core::ptr;

#[cfg(windows)]
use super::constants::{ERROR_INVALID_HANDLE, LOAD_LIBRARY_SEARCH_SYSTEM32};
#[cfg(windows)]
use super::kernel32::{FreeLibrary, GetProcAddress, LoadLibraryExW};
#[cfg(windows)]
use super::types::{to_wide_null, try_to_wide_null, HWND, INVALID_HANDLE_VALUE};
use super::types::{DWORD, GUID, HANDLE, LPCWSTR, LPVOID, LPWSTR};
#[cfg(windows)]
use crate::os::win32::Win32Error;

pub const WTD_UI_NONE: DWORD = 2;
pub const WTD_REVOKE_NONE: DWORD = 0;
pub const WTD_REVOKE_WHOLECHAIN: DWORD = 1;
pub const WTD_CHOICE_FILE: DWORD = 1;
pub const WTD_STATEACTION_VERIFY: DWORD = 1;
pub const WTD_STATEACTION_CLOSE: DWORD = 2;
pub const WTD_REVOCATION_CHECK_CHAIN: DWORD = 0x0000_0040;
pub const WTD_SAFER_FLAG: DWORD = 0x0000_0100;
pub const WTD_DISABLE_MD2_MD4: DWORD = 0x0000_2000;
pub const WTD_UICONTEXT_EXECUTE: DWORD = 0;

/// `{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`).
pub const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID::from_parts(
    0x00AA_C56B,
    0xCD44,
    0x11D0,
    [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
);

#[repr(C)]
pub struct WINTRUST_FILE_INFO {
    pub cbStruct: DWORD,
    pub pcwszFilePath: LPCWSTR,
    pub hFile: HANDLE,
    pub pgKnownSubject: *mut GUID,
}

#[repr(C)]
pub struct WINTRUST_DATA {
    pub cbStruct: DWORD,
    pub pPolicyCallbackData: LPVOID,
    pub pSIPClientData: LPVOID,
    pub dwUIChoice: DWORD,
    pub fdwRevocationChecks: DWORD,
    pub dwUnionChoice: DWORD,
    pub pFile: *mut WINTRUST_FILE_INFO,
    pub dwStateAction: DWORD,
    pub hWVTStateData: HANDLE,
    pub pwszURLReference: LPWSTR,
    pub dwProvFlags: DWORD,
    pub dwUIContext: DWORD,
    pub pSignatureSettings: LPVOID,
}

#[cfg(windows)]
type WinVerifyTrustFn = unsafe extern "system" fn(HWND, *mut GUID, LPVOID) -> i32;

/// Extracts the signed 32-bit `HRESULT` preserved inside a `WinVerifyTrust` `Win32Error`.
#[inline]
pub const fn wintrust_hresult(err: crate::os::win32::Win32Error) -> i32 {
    err.code() as i32
}

/// Verifies a Windows PE file's Authenticode signature using `wintrust.dll` from System32.
/// Preserves the exact `HRESULT` code in the returned `Win32Error` on failure.
#[cfg(windows)]
pub fn verify_authenticode_file(path: &str, check_revocation: bool) -> Result<(), Win32Error> {
    verify_authenticode_inner(path, ptr::null_mut(), check_revocation)
}

/// Verifies an already-open file handle's Authenticode signature (avoids path TOCTOU).
/// Preserves the exact `HRESULT` code in the returned `Win32Error` on failure.
#[cfg(windows)]
pub fn verify_authenticode_handle(
    path: &str,
    h_file: HANDLE,
    check_revocation: bool,
) -> Result<(), Win32Error> {
    if h_file.is_null() || h_file == INVALID_HANDLE_VALUE {
        return Err(Win32Error::from_code(ERROR_INVALID_HANDLE));
    }
    verify_authenticode_inner(path, h_file, check_revocation)
}

#[cfg(windows)]
fn verify_authenticode_inner(path: &str, h_file: HANDLE, check_revocation: bool) -> Result<(), Win32Error> {
    let wide_path = try_to_wide_null(path)?;
    let dll = to_wide_null("wintrust.dll");
    // SAFETY: Loads system DLL strictly from System32 to prevent search-order hijacking.
    let module = unsafe { LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() { return Err(Win32Error::last_error()); }
    let res = (|| {
        let sym = b"WinVerifyTrust\0";
        // SAFETY: `module` is a valid loaded DLL handle; `sym` is NUL-terminated ASCII.
        let raw = unsafe { GetProcAddress(module, sym.as_ptr()) };
        if raw.is_null() { return Err(Win32Error::last_error()); }
        // SAFETY: `WinVerifyTrust` matches Win32 `WinVerifyTrustFn` signature in `wintrust.h`.
        let verify_fn: WinVerifyTrustFn = unsafe { transmute(raw) };
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as DWORD,
            pcwszFilePath: wide_path.as_ptr(),
            hFile: h_file,
            pgKnownSubject: ptr::null_mut(),
        };
        let prov_flags = WTD_SAFER_FLAG | WTD_DISABLE_MD2_MD4
            | if check_revocation { WTD_REVOCATION_CHECK_CHAIN } else { 0 };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as DWORD,
            pPolicyCallbackData: ptr::null_mut(),
            pSIPClientData: ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: if check_revocation { WTD_REVOKE_WHOLECHAIN } else { WTD_REVOKE_NONE },
            dwUnionChoice: WTD_CHOICE_FILE,
            pFile: &mut file_info,
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: ptr::null_mut(),
            pwszURLReference: ptr::null_mut(),
            dwProvFlags: prov_flags,
            dwUIContext: WTD_UICONTEXT_EXECUTE,
            pSignatureSettings: ptr::null_mut(),
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let invalid_hwnd = (-1isize) as HWND;
        // SAFETY: All pointers remain valid for the duration of `verify_fn`.
        let status = unsafe { verify_fn(invalid_hwnd, &mut action, (&mut data as *mut WINTRUST_DATA).cast()) };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: Closes state handle allocated during `WTD_STATEACTION_VERIFY`.
        let _ = unsafe { verify_fn(invalid_hwnd, &mut action, (&mut data as *mut WINTRUST_DATA).cast()) };
        if status == 0 { Ok(()) } else { Err(Win32Error::from_code(status as u32)) }
    })();
    // SAFETY: Matches successful `LoadLibraryExW`.
    unsafe { let _ = FreeLibrary(module); }
    res
}
