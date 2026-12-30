//! Lifetime-safe RAII wrapper for WFP `FWPM_CONDITION_ALE_APP_ID` blobs (`FwpmGetAppIdFromFileName0`).

use core::ptr;
use std::path::Path;

use super::errors::check_wfp;
use super::ffi::{FwpuclntApi, FWP_BYTE_BLOB};
use crate::os::net::{validate_win32_str, OsNetError, OsNetResult};
use crate::os::win32::ffi::types::{to_wide_null, LPVOID};

/// Normalizes a filesystem path for `FwpmGetAppIdFromFileName0`.
///
/// Strips Windows verbatim prefixes (`\\?\UNC\server\share` → `\\server\share`,
/// `\\?\C:\path` → `C:\path`) that `std::fs::canonicalize` adds, because BFE expects
/// standard Win32 DOS/UNC paths before converting to NT `\device\harddiskvolumeX\...`.
pub fn normalize_wfp_app_path(path: &Path) -> OsNetResult<String> {
    let raw = path
        .to_str()
        .ok_or(OsNetError::InvalidInput("WFP app path must be valid UTF-8"))?;
    let trimmed = raw.trim();
    let tb = trimmed.as_bytes();
    if tb.get(..14).is_some_and(|p| p.eq_ignore_ascii_case(br"\\?\GLOBALROOT"))
        && matches!(tb.get(14), None | Some(b'\\') | Some(b'/'))
    {
        return Err(OsNetError::InvalidInput("WFP app path must not use GLOBALROOT prefix"));
    }
    let normalized = if tb.get(..8).is_some_and(|p| p.eq_ignore_ascii_case(br"\\?\UNC\")) {
        format!(r"\\{}", &trimmed[8..])
    } else if let Some(dos) = trimmed.strip_prefix(r"\\?\") {
        dos.to_owned()
    } else {
        trimmed.to_owned()
    };
    validate_win32_str(&normalized, "WFP app path must be non-empty without NUL")?;
    Ok(normalized)
}

/// RAII owner of a BFE-allocated `FWP_BYTE_BLOB` returned by `FwpmGetAppIdFromFileName0`.
///
/// Borrows `&'a FwpuclntApi` so Rust's borrow checker statically guarantees `FwpmFreeMemory0`
/// always executes BEFORE `fwpuclnt.dll` can be unloaded via `FreeLibrary`.
pub struct WfpAppIdBlob<'a> {
    api: &'a FwpuclntApi,
    raw: *mut FWP_BYTE_BLOB,
}

impl<'a> WfpAppIdBlob<'a> {
    /// Resolves an on-disk executable path into a kernel WFP AppId byte blob.
    pub fn from_path(api: &'a FwpuclntApi, path: &Path) -> OsNetResult<Self> {
        let normalized = normalize_wfp_app_path(path)?;
        let wide = to_wide_null(&normalized);
        let mut raw: *mut FWP_BYTE_BLOB = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16; `raw` receives a BFE-owned blob on success.
        let status = unsafe { (api.FwpmGetAppIdFromFileName0)(wide.as_ptr(), &mut raw) };
        check_wfp("FwpmGetAppIdFromFileName0", status)?;
        if raw.is_null() {
            return Err(OsNetError::Win32 { op: "FwpmGetAppIdFromFileName0", code: 87 });
        }
        Ok(Self { api, raw })
    }

    /// Returns the non-null `FWP_BYTE_BLOB` pointer valid for the lifetime of `self`.
    #[inline]
    pub const fn as_mut_ptr(&self) -> *mut FWP_BYTE_BLOB {
        self.raw
    }
}

impl Drop for WfpAppIdBlob<'_> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            let mut ptr_void: LPVOID = self.raw.cast();
            // SAFETY: `self.raw` was allocated by `FwpmGetAppIdFromFileName0` and `self.api`
            // keeps `fwpuclnt.dll` loaded for `'a`.
            unsafe { (self.api.FwpmFreeMemory0)(&mut ptr_void) };
            self.raw = ptr::null_mut();
        }
    }
}
