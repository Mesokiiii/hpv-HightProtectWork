//! Windows SCM registration and read-only existence query helpers for `ServiceController`.

#[cfg(windows)]
use core::ptr;
#[cfg(windows)]
use core::sync::atomic::Ordering;

#[cfg(windows)]
use super::lifecycle::ServiceController;
#[cfg(windows)]
use super::scm_ffi::{
    ERROR_SERVICE_DOES_NOT_EXIST, LPHANDLER_FUNCTION_EX, OpenSCManagerW, OpenServiceW,
    RegisterServiceCtrlHandlerExW, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, ScHandle,
};
#[cfg(windows)]
use crate::os::net::{OsNetError, OsNetResult};
#[cfg(windows)]
use crate::os::win32::ffi::types::{to_wide_null, LPVOID};

#[cfg(windows)]
impl ServiceController {
    /// Registers `handler` with the live Windows SCM for this service name.
    /// # Safety
    /// `context` must remain valid for all SCM callbacks while the service is registered.
    pub unsafe fn register_handler(&self, handler: LPHANDLER_FUNCTION_EX, context: LPVOID) -> OsNetResult<()> {
        let wide = to_wide_null(self.service_name());
        let handle = unsafe { RegisterServiceCtrlHandlerExW(wide.as_ptr(), handler, context) };
        if handle.is_null() {
            return Err(OsNetError::last_error("RegisterServiceCtrlHandlerExW"));
        }
        self.status_handle.store(handle as usize, Ordering::Release);
        Ok(())
    }

    /// Read-only SCM query checking whether this service is registered on the host.
    pub fn query_service_exists(&self) -> OsNetResult<bool> {
        let scm = ScHandle::from_raw(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) })
            .ok_or_else(|| OsNetError::last_error("OpenSCManagerW"))?;
        let wide = to_wide_null(self.service_name());
        let svc = unsafe { OpenServiceW(scm.raw(), wide.as_ptr(), SERVICE_QUERY_STATUS) };
        if ScHandle::from_raw(svc).is_some() {
            return Ok(true);
        }
        let err = OsNetError::last_error("OpenServiceW");
        if err.win32_code() == Some(ERROR_SERVICE_DOES_NOT_EXIST) { Ok(false) } else { Err(err) }
    }
}
