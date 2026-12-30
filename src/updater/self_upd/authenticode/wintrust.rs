//! Windows Authenticode verification via `System32\wintrust.dll` with cache-only
//! revocation checking, disabled MD2/MD4, and HRESULT error detail preservation.

use std::path::Path;

use crate::updater::error::UpdateError;

#[cfg(windows)]
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;
#[cfg(windows)]
const WTD_DISABLE_MD2_MD4: u32 = 0x0000_2000;

/// Maps common `WinVerifyTrust` / CryptoAPI HRESULT codes to descriptive static messages.
pub fn format_hresult_detail(hr: u32) -> &'static str {
    match hr {
        0x800B_0001 => "WinVerifyTrust TRUST_E_PROVIDER_UNKNOWN (0x800B0001)",
        0x800B_0002 => "WinVerifyTrust TRUST_E_ACTION_UNKNOWN (0x800B0002)",
        0x800B_0003 => "WinVerifyTrust TRUST_E_SUBJECT_FORM_UNKNOWN (0x800B0003)",
        0x800B_0004 => "WinVerifyTrust TRUST_E_SUBJECT_NOT_TRUSTED (0x800B0004)",
        0x800B_0100 => "WinVerifyTrust TRUST_E_NOSIGNATURE (0x800B0100)",
        0x800B_0101 => "WinVerifyTrust CERT_E_EXPIRED (0x800B0101)",
        0x800B_0109 => "WinVerifyTrust CERT_E_UNTRUSTEDROOT (0x800B0109)",
        0x800B_010C => "WinVerifyTrust CERT_E_REVOKED (0x800B010C)",
        0x800B_010E => "WinVerifyTrust CERT_E_REVOCATION_FAILURE (0x800B010E)",
        0x800B_0111 => "WinVerifyTrust TRUST_E_EXPLICIT_DISTRUST (0x800B0111)",
        0x8009_2026 => "WinVerifyTrust CRYPT_E_SECURITY_SETTINGS (0x80092026)",
        0x8009_6010 => "WinVerifyTrust TRUST_E_BAD_DIGEST (0x80096010)",
        _ => "WinVerifyTrust rejected binary signature (unknown HRESULT)",
    }
}

/// Verifies Windows OS Authenticode trust on a staged file via `System32\wintrust.dll`.
///
/// Uses `WTD_REVOKE_WHOLECHAIN` + `WTD_REVOCATION_CHECK_CHAIN` + `WTD_CACHE_ONLY_URL_RETRIEVAL`
/// + `WTD_DISABLE_MD2_MD4` so offline hosts never stall while cached CRL/revocation and weak
/// digest bans stay enforced.
#[cfg(windows)]
pub fn verify_file_authenticode(path: &Path) -> Result<(), UpdateError> {
    verify_file_authenticode_with_code(path).map_err(|(_, err)| err)
}

/// Variant of [`verify_file_authenticode`] that also returns the raw Win32/HRESULT code.
#[cfg(windows)]
pub fn verify_file_authenticode_with_code(path: &Path) -> Result<(), (Option<u32>, UpdateError)> {
    use core::mem::{size_of, transmute};
    use core::ptr;
    use crate::os::win32::ffi::{
        constants::LOAD_LIBRARY_SEARCH_SYSTEM32,
        kernel32::{FreeLibrary, GetProcAddress, LoadLibraryExW},
        types::{to_wide_null, DWORD, GUID, HWND, LPVOID},
        wintrust::{
            WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
            WTD_REVOCATION_CHECK_CHAIN, WTD_REVOKE_WHOLECHAIN, WTD_SAFER_FLAG,
            WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UICONTEXT_EXECUTE, WTD_UI_NONE,
        },
    };
    type WinVerifyTrustFn = unsafe extern "system" fn(HWND, *mut GUID, LPVOID) -> i32;

    let path_str = path.to_str().ok_or((
        None,
        UpdateError::AuthenticodeFailed("non-UTF8 path for WinVerifyTrust"),
    ))?;
    let dll = to_wide_null("wintrust.dll");
    // SAFETY: Loads strictly from System32 to prevent DLL search-order hijacking.
    let module = unsafe { LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err((None, UpdateError::AuthenticodeFailed("failed to load System32\\wintrust.dll")));
    }
    let res = (|| {
        // SAFETY: `module` is valid; symbol name is NUL-terminated ASCII.
        let raw = unsafe { GetProcAddress(module, b"WinVerifyTrust\0".as_ptr()) };
        if raw.is_null() {
            return Err((None, UpdateError::AuthenticodeFailed("WinVerifyTrust export missing")));
        }
        // SAFETY: Matches Win32 `WinVerifyTrust` ABI.
        let verify_fn: WinVerifyTrustFn = unsafe { transmute(raw) };
        let wide_path = to_wide_null(path_str);
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as DWORD,
            pcwszFilePath: wide_path.as_ptr(),
            hFile: ptr::null_mut(),
            pgKnownSubject: ptr::null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as DWORD,
            pPolicyCallbackData: ptr::null_mut(),
            pSIPClientData: ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwUnionChoice: WTD_CHOICE_FILE,
            pFile: &mut file_info,
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: ptr::null_mut(),
            pwszURLReference: ptr::null_mut(),
            dwProvFlags: WTD_REVOCATION_CHECK_CHAIN
                | WTD_CACHE_ONLY_URL_RETRIEVAL
                | WTD_DISABLE_MD2_MD4
                | WTD_SAFER_FLAG,
            dwUIContext: WTD_UICONTEXT_EXECUTE,
            pSignatureSettings: ptr::null_mut(),
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let hwnd = (-1isize) as HWND;
        // SAFETY: All pointers remain alive for the synchronous `WinVerifyTrust` call.
        let status = unsafe { verify_fn(hwnd, &mut action, (&mut data as *mut WINTRUST_DATA).cast()) };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: Releases state handle allocated by `WTD_STATEACTION_VERIFY`.
        let _ = unsafe { verify_fn(hwnd, &mut action, (&mut data as *mut WINTRUST_DATA).cast()) };
        if status == 0 {
            Ok(())
        } else {
            let hr = status as u32;
            Err((Some(hr), UpdateError::AuthenticodeFailed(format_hresult_detail(hr))))
        }
    })();
    // SAFETY: Matches successful `LoadLibraryExW`.
    unsafe { let _ = FreeLibrary(module); }
    res
}

/// Non-Windows fallback: Windows OS Authenticode is unavailable.
#[cfg(not(windows))]
pub fn verify_file_authenticode(_path: &Path) -> Result<(), UpdateError> {
    Err(UpdateError::AuthenticodeFailed("WinVerifyTrust unavailable on non-Windows"))
}

/// Non-Windows fallback matching the Windows HRESULT helper signature.
#[cfg(not(windows))]
pub fn verify_file_authenticode_with_code(_path: &Path) -> Result<(), (Option<u32>, UpdateError)> {
    Err((None, UpdateError::AuthenticodeFailed("WinVerifyTrust unavailable on non-Windows")))
}
