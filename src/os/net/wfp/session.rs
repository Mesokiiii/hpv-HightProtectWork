//! Crash-safe RAII `WfpDynamicSession` backed by `FWPM_SESSION_FLAG_DYNAMIC`.
//!
//! Windows BFE automatically removes all dynamic sublayers and filters if the process dies.

use core::ptr;
use std::path::Path;

use super::app_id::WfpAppIdBlob;
use super::errors::{check_wfp, FWP_E_FILTER_NOT_FOUND};
use super::ffi::{
    generate_dynamic_sublayer_guid, FwpuclntApi, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_BYTE_BLOB, RPC_C_AUTHN_DEFAULT,
};
use crate::os::net::{validate_win32_str, OsNetError, OsNetResult};
use crate::os::win32::ffi::types::{to_wide_null, GUID, HANDLE};

pub const DEFAULT_SESSION_NAME: &str = "new_hpw Strict Route";
pub const DEFAULT_SESSION_DESC: &str = "Crash-safe dynamic strict-route VPN firewall session";

/// RAII owner of a dynamic Windows Filtering Platform (BFE) engine handle.
pub struct WfpDynamicSession {
    engine: HANDLE,
    api: FwpuclntApi,
    sublayer_key: GUID,
    sublayer_committed: bool,
    sublayer_pending: bool,
    in_txn: bool,
}

// SAFETY: BFE RPC handles can move across threads; `&mut self` serializes transactions.
unsafe impl Send for WfpDynamicSession {}

impl WfpDynamicSession {
    /// Opens a dynamic WFP engine session (`FWPM_SESSION_FLAG_DYNAMIC = 0x00000001`).
    ///
    /// Passes `GUID::zeroed()` as `sessionKey` so BFE generates a unique session GUID and
    /// allocates a unique per-session dynamic sublayer GUID to avoid UAC restart collisions.
    pub fn open(session_name: &str, description: &str) -> OsNetResult<Self> {
        validate_win32_str(session_name, "WFP session name must be non-empty without NUL")?;
        validate_win32_str(description, "WFP session description must be non-empty without NUL")?;
        let api = FwpuclntApi::load()?;
        let (mut wide_name, mut wide_desc) = (to_wide_null(session_name), to_wide_null(description));
        let mut session = FWPM_SESSION0::zeroed();
        session.sessionKey = GUID::zeroed();
        session.displayData = FWPM_DISPLAY_DATA0 { name: wide_name.as_mut_ptr(), description: wide_desc.as_mut_ptr() };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        let mut engine: HANDLE = ptr::null_mut();
        // SAFETY: `session` and UTF-16 buffers stay live across `FwpmEngineOpen0`.
        let st = unsafe { (api.FwpmEngineOpen0)(ptr::null(), RPC_C_AUTHN_DEFAULT, ptr::null_mut(), &session, &mut engine) };
        check_wfp("FwpmEngineOpen0", st)?;
        if engine.is_null() { return Err(OsNetError::from_win32("FwpmEngineOpen0", 6)); }
        Ok(Self {
            engine, api, sublayer_key: generate_dynamic_sublayer_guid(),
            sublayer_committed: false, sublayer_pending: false, in_txn: false,
        })
    }

    #[inline]
    pub fn open_default() -> OsNetResult<Self> { Self::open(DEFAULT_SESSION_NAME, DEFAULT_SESSION_DESC) }

    pub fn begin_transaction(&mut self) -> OsNetResult<()> {
        if self.in_txn { return Err(OsNetError::InvalidState("WFP transaction already active")); }
        check_wfp("FwpmTransactionBegin0", unsafe { (self.api.FwpmTransactionBegin0)(self.engine, 0) })?;
        self.in_txn = true;
        Ok(())
    }

    pub fn commit_transaction(&mut self) -> OsNetResult<()> {
        if !self.in_txn { return Err(OsNetError::InvalidState("no active WFP transaction to commit")); }
        let st = unsafe { (self.api.FwpmTransactionCommit0)(self.engine) };
        self.in_txn = false;
        let res = check_wfp("FwpmTransactionCommit0", st);
        if res.is_ok() && self.sublayer_pending { self.sublayer_committed = true; }
        self.sublayer_pending = false;
        res
    }

    pub fn abort_transaction(&mut self) -> OsNetResult<()> {
        if !self.in_txn { return Ok(()); }
        let st = unsafe { (self.api.FwpmTransactionAbort0)(self.engine) };
        self.in_txn = false;
        self.sublayer_pending = false;
        check_wfp("FwpmTransactionAbort0", st)
    }

    /// Registers a non-persistent sublayer tied to this dynamic session (idempotent per session).
    pub fn register_sublayer(&mut self, key: GUID, name: &str, desc: &str, weight: u16) -> OsNetResult<()> {
        if (self.sublayer_committed || self.sublayer_pending) && self.sublayer_key == key { return Ok(()); }
        validate_win32_str(name, "WFP sublayer name must be non-empty without NUL")?;
        validate_win32_str(desc, "WFP sublayer description must be non-empty without NUL")?;
        let (mut wide_name, mut wide_desc) = (to_wide_null(name), to_wide_null(desc));
        let sub = FWPM_SUBLAYER0 {
            subLayerKey: key,
            displayData: FWPM_DISPLAY_DATA0 { name: wide_name.as_mut_ptr(), description: wide_desc.as_mut_ptr() },
            flags: 0, providerKey: ptr::null_mut(), providerData: FWP_BYTE_BLOB::zeroed(), weight,
        };
        check_wfp("FwpmSubLayerAdd0", unsafe { (self.api.FwpmSubLayerAdd0)(self.engine, &sub, ptr::null_mut()) })?;
        self.sublayer_key = key;
        if self.in_txn { self.sublayer_pending = true; } else { self.sublayer_committed = true; }
        Ok(())
    }

    /// Resolves `path` to an RAII `WfpAppIdBlob` borrowing this session's `fwpuclnt.dll` handle.
    pub fn resolve_app_id(&self, path: &Path) -> OsNetResult<WfpAppIdBlob<'_>> {
        WfpAppIdBlob::from_path(&self.api, path)
    }

    pub fn add_filter_raw(&self, filter: &FWPM_FILTER0) -> OsNetResult<u64> {
        let mut filter_id: u64 = 0;
        let st = unsafe { (self.api.FwpmFilterAdd0)(self.engine, filter, ptr::null_mut(), &mut filter_id) };
        check_wfp("FwpmFilterAdd0", st)?;
        Ok(filter_id)
    }

    pub fn delete_filter_by_id(&self, filter_id: u64) -> OsNetResult<()> {
        check_wfp("FwpmFilterDeleteById0", unsafe { (self.api.FwpmFilterDeleteById0)(self.engine, filter_id) })
    }

    /// Deletes `filter_id`, tolerating `FWP_E_FILTER_NOT_FOUND` for idempotent atomic swaps.
    pub fn delete_filter_by_id_if_exists(&self, filter_id: u64) -> OsNetResult<()> {
        let st = unsafe { (self.api.FwpmFilterDeleteById0)(self.engine, filter_id) };
        if st == FWP_E_FILTER_NOT_FOUND { Ok(()) } else { check_wfp("FwpmFilterDeleteById0", st) }
    }

    #[inline] pub const fn sublayer_key(&self) -> GUID { self.sublayer_key }
    #[inline] pub const fn is_in_transaction(&self) -> bool { self.in_txn }
}

impl Drop for WfpDynamicSession {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            if self.in_txn {
                unsafe { let _ = (self.api.FwpmTransactionAbort0)(self.engine); }
                self.in_txn = false;
            }
            // SAFETY: Close engine before `self.api` drops and unloads `fwpuclnt.dll`.
            unsafe { let _ = (self.api.FwpmEngineClose0)(self.engine); }
            self.engine = ptr::null_mut();
        }
    }
}
