//! Windows Filtering Platform (`FWP_E_*`, BFE, RPC) error codes and diagnostic helpers.

use crate::os::net::{OsNetError, OsNetResult};
use crate::os::win32::ffi::constants::{ERROR_ACCESS_DENIED, ERROR_SUCCESS};

/// COM/HRESULT access denied (`E_ACCESSDENIED`) returned by some BFE/RPC ACL paths.
pub const E_ACCESSDENIED: u32 = 0x8007_0005;
/// Windows Base Filtering Engine (BFE) service is stopped (`ERROR_SERVICE_NOT_ACTIVE`).
pub const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
/// RPC server unavailable (BFE service disabled or unreachable).
pub const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;
/// RPC endpoint not registered (BFE service not listening).
pub const EPT_S_NOT_REGISTERED: u32 = 1753;

// WFP Status Codes (`winerror.h`)
pub const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
pub const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
pub const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
pub const FWP_E_DYNAMIC_SESSION_IN_PROGRESS: u32 = 0x8032_000B;
pub const FWP_E_TXN_IN_PROGRESS: u32 = 0x8032_000E;
pub const FWP_E_SESSION_ABORTED: u32 = 0x8032_0010;
pub const FWP_E_TIMEOUT: u32 = 0x8032_0012;
pub const FWP_E_INVALID_FLAGS: u32 = 0x8032_001E;
pub const FWP_E_INVALID_WEIGHT: u32 = 0x8032_0025;
pub const FWP_E_MATCH_TYPE_MISMATCH: u32 = 0x8032_0026;
pub const FWP_E_TYPE_MISMATCH: u32 = 0x8032_0027;
pub const FWP_E_INVALID_PARAMETER: u32 = 0x8032_0035;

/// Returns `true` if `code` indicates missing Administrator / LocalSystem privileges.
#[inline]
pub const fn is_access_denied(code: u32) -> bool {
    code == ERROR_ACCESS_DENIED || code == E_ACCESSDENIED
}

/// Returns `true` if `code` indicates Windows Base Filtering Engine (BFE) is unavailable.
#[inline]
pub const fn is_bfe_unavailable(code: u32) -> bool {
    code == ERROR_SERVICE_NOT_ACTIVE
        || code == RPC_S_SERVER_UNAVAILABLE
        || code == EPT_S_NOT_REGISTERED
}

/// Maps well-known WFP/BFE Win32/HRESULT codes to symbolic names for diagnostics.
#[inline]
pub const fn wfp_status_name(code: u32) -> Option<&'static str> {
    match code {
        ERROR_ACCESS_DENIED => Some("ERROR_ACCESS_DENIED"),
        E_ACCESSDENIED => Some("E_ACCESSDENIED"),
        ERROR_SERVICE_NOT_ACTIVE => Some("ERROR_SERVICE_NOT_ACTIVE (BFE stopped)"),
        RPC_S_SERVER_UNAVAILABLE => Some("RPC_S_SERVER_UNAVAILABLE (BFE unavailable)"),
        EPT_S_NOT_REGISTERED => Some("EPT_S_NOT_REGISTERED (BFE endpoint missing)"),
        FWP_E_FILTER_NOT_FOUND => Some("FWP_E_FILTER_NOT_FOUND"),
        FWP_E_SUBLAYER_NOT_FOUND => Some("FWP_E_SUBLAYER_NOT_FOUND"),
        FWP_E_ALREADY_EXISTS => Some("FWP_E_ALREADY_EXISTS"),
        FWP_E_DYNAMIC_SESSION_IN_PROGRESS => Some("FWP_E_DYNAMIC_SESSION_IN_PROGRESS"),
        FWP_E_TXN_IN_PROGRESS => Some("FWP_E_TXN_IN_PROGRESS"),
        FWP_E_SESSION_ABORTED => Some("FWP_E_SESSION_ABORTED"),
        FWP_E_TIMEOUT => Some("FWP_E_TIMEOUT"),
        FWP_E_INVALID_FLAGS => Some("FWP_E_INVALID_FLAGS"),
        FWP_E_INVALID_WEIGHT => Some("FWP_E_INVALID_WEIGHT"),
        FWP_E_MATCH_TYPE_MISMATCH => Some("FWP_E_MATCH_TYPE_MISMATCH"),
        FWP_E_TYPE_MISMATCH => Some("FWP_E_TYPE_MISMATCH"),
        FWP_E_INVALID_PARAMETER => Some("FWP_E_INVALID_PARAMETER"),
        _ => None,
    }
}

/// Checks a WFP API return code, elevating both `ERROR_ACCESS_DENIED` and `E_ACCESSDENIED`.
#[inline]
pub const fn check_wfp(op: &'static str, status: u32) -> OsNetResult<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else if is_access_denied(status) {
        Err(OsNetError::AccessDenied(op))
    } else {
        Err(OsNetError::Win32 { op, code: status })
    }
}

/// Formats an [`OsNetError`] into a structured Kill-Switch message with `KS_NEEDS_ADMIN:` prefix
/// on elevation errors and symbolic `FWP_E_*` / BFE diagnostics for daemon & UI handlers.
pub fn format_wfp_error(err: &OsNetError) -> String {
    match err {
        OsNetError::AccessDenied(op) => {
            format!("KS_NEEDS_ADMIN: Kill Switch requires Administrator privileges ({op})")
        }
        OsNetError::Win32 { op, code } if is_bfe_unavailable(*code) => {
            let name = wfp_status_name(*code).unwrap_or("BFE_UNAVAILABLE");
            format!("WFP_BFE_UNAVAILABLE: Windows Base Filtering Engine not running ({name} during {op})")
        }
        OsNetError::Win32 { op, code } => match wfp_status_name(*code) {
            Some(name) => format!("WFP error {name} (0x{code:08x}) during {op}"),
            None => err.to_string(),
        },
        _ => err.to_string(),
    }
}
