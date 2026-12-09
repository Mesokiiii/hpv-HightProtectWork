//! Windows Authenticode verification delegating to `crate::os::win32::ffi::wintrust`.

use std::path::Path;

use crate::updater::error::UpdateError;

/// Verifies Windows OS Authenticode trust on a staged file via `System32\wintrust.dll`.
///
/// Revocation network fetches are disabled (`check_revocation = false`) so offline or
/// proxied hosts never stall during staged update verification.
#[cfg(windows)]
pub fn verify_file_authenticode(path: &Path) -> Result<(), UpdateError> {
    let path_str = path
        .to_str()
        .ok_or(UpdateError::AuthenticodeFailed("non-UTF8 path for WinVerifyTrust"))?;
    crate::os::win32::ffi::wintrust::verify_authenticode_file(path_str, false)
        .map_err(|_| UpdateError::AuthenticodeFailed("WinVerifyTrust rejected binary signature"))
}

/// Non-Windows fallback: Windows OS Authenticode is unavailable.
#[cfg(not(windows))]
pub fn verify_file_authenticode(_path: &Path) -> Result<(), UpdateError> {
    Err(UpdateError::AuthenticodeFailed(
        "WinVerifyTrust unavailable on non-Windows",
    ))
}
