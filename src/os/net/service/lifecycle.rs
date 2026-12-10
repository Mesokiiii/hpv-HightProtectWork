//! Cache-line aligned lock-free SCM `ServiceController`.

#[cfg(windows)]
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

pub use super::state::{ServiceControl, ServiceState};

use super::scm_ffi::{
    ERROR_CALL_NOT_IMPLEMENTED, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_STATUS,
    SERVICE_STATUS_HANDLE, SERVICE_WIN32_OWN_PROCESS,
};
#[cfg(windows)]
use super::scm_ffi::{
    ERROR_SERVICE_DOES_NOT_EXIST, LPHANDLER_FUNCTION_EX, OpenSCManagerW, OpenServiceW,
    RegisterServiceCtrlHandlerExW, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, ScHandle,
    SetServiceStatus,
};
use crate::os::net::{validate_win32_str, OsNetError, OsNetResult};
use crate::os::win32::ffi::constants::ERROR_SUCCESS;
#[cfg(windows)]
use crate::os::win32::ffi::types::{to_wide_null, LPVOID};

/// Thread-safe SCM service lifecycle controller (works standalone and under Windows SCM).
#[repr(C, align(64))]
pub struct ServiceController {
    state: AtomicU8,
    stop_requested: AtomicBool,
    checkpoint: AtomicU32,
    status_handle: AtomicUsize,
    service_name: String,
}

impl ServiceController {
    /// Creates a new `Stopped` controller for `service_name`.
    pub fn new(service_name: impl Into<String>) -> OsNetResult<Self> {
        let name = service_name.into();
        validate_win32_str(&name, "service name must be non-empty without NUL")?;
        Ok(Self {
            state: AtomicU8::new(ServiceState::Stopped as u8),
            stop_requested: AtomicBool::new(false),
            checkpoint: AtomicU32::new(0),
            status_handle: AtomicUsize::new(0),
            service_name: name,
        })
    }

    #[inline]
    pub fn service_name(&self) -> &str { &self.service_name }
    #[inline]
    pub fn state(&self) -> ServiceState { ServiceState::from_u8(self.state.load(Ordering::Acquire)) }
    #[inline]
    pub fn is_stop_requested(&self) -> bool { self.stop_requested.load(Ordering::Acquire) }

    /// Builds an ABI-exact `SERVICE_STATUS` structure for the target state.
    pub fn build_status(&self, target: ServiceState, wait_hint_ms: u32, exit_code: u32) -> SERVICE_STATUS {
        let accepted = if target == ServiceState::Running {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        };
        let cp = match target {
            ServiceState::Starting | ServiceState::Stopping => self.checkpoint.fetch_add(1, Ordering::Relaxed) + 1,
            ServiceState::Running | ServiceState::Stopped => {
                self.checkpoint.store(0, Ordering::Relaxed);
                0
            }
        };
        SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: target.to_win32_state(),
            dwControlsAccepted: accepted,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: cp,
            dwWaitHint: wait_hint_ms,
        }
    }

    /// Atomically validates & applies a `ServiceState` transition and reports to SCM if registered.
    pub fn transition(&self, next: ServiceState, wait_hint_ms: u32, exit_code: u32) -> OsNetResult<()> {
        let cur = self.state();
        if !cur.can_transition_to(next) {
            return Err(OsNetError::InvalidState("illegal service lifecycle transition"));
        }
        self.state
            .compare_exchange(cur as u8, next as u8, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| OsNetError::InvalidState("concurrent service state transition"))?;
        if next == ServiceState::Starting {
            self.stop_requested.store(false, Ordering::Release);
        }
        let status = self.build_status(next, wait_hint_ms, exit_code);
        let raw_handle = self.status_handle.load(Ordering::Acquire) as SERVICE_STATUS_HANDLE;
        #[cfg(windows)]
        if !raw_handle.is_null() && unsafe { SetServiceStatus(raw_handle, &status) } == 0 {
            return Err(OsNetError::last_error("SetServiceStatus"));
        }
        let _ = (status, raw_handle);
        Ok(())
    }

    #[inline]
    pub fn report_starting(&self, wait_hint_ms: u32) -> OsNetResult<()> { self.transition(ServiceState::Starting, wait_hint_ms, 0) }
    #[inline]
    pub fn report_running(&self) -> OsNetResult<()> { self.transition(ServiceState::Running, 0, 0) }
    #[inline]
    pub fn report_stopping(&self, wait_hint_ms: u32) -> OsNetResult<()> { self.transition(ServiceState::Stopping, wait_hint_ms, 0) }
    #[inline]
    pub fn report_stopped(&self, exit_code: u32) -> OsNetResult<()> { self.transition(ServiceState::Stopped, 0, exit_code) }

    /// Processes an SCM control signal, flagging stop on `Stop`/`Shutdown`.
    pub fn handle_control(&self, control: ServiceControl) -> u32 {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                self.stop_requested.store(true, Ordering::Release);
                ERROR_SUCCESS
            }
            ServiceControl::Interrogate => ERROR_SUCCESS,
            ServiceControl::Unknown(_) => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    /// Registers `handler` with the live Windows SCM for this service name.
    /// # Safety
    /// `context` must remain valid for all SCM callbacks while the service is registered.
    #[cfg(windows)]
    pub unsafe fn register_handler(&self, handler: LPHANDLER_FUNCTION_EX, context: LPVOID) -> OsNetResult<()> {
        let wide = to_wide_null(&self.service_name);
        let handle = unsafe { RegisterServiceCtrlHandlerExW(wide.as_ptr(), handler, context) };
        if handle.is_null() {
            return Err(OsNetError::last_error("RegisterServiceCtrlHandlerExW"));
        }
        self.status_handle.store(handle as usize, Ordering::Release);
        Ok(())
    }

    /// Read-only SCM query checking whether this service is registered on the host.
    #[cfg(windows)]
    pub fn query_service_exists(&self) -> OsNetResult<bool> {
        let scm = ScHandle::from_raw(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) })
            .ok_or_else(|| OsNetError::last_error("OpenSCManagerW"))?;
        let wide = to_wide_null(&self.service_name);
        let svc = unsafe { OpenServiceW(scm.raw(), wide.as_ptr(), SERVICE_QUERY_STATUS) };
        if ScHandle::from_raw(svc).is_some() {
            return Ok(true);
        }
        let err = OsNetError::last_error("OpenServiceW");
        if err.win32_code() == Some(ERROR_SERVICE_DOES_NOT_EXIST) { Ok(false) } else { Err(err) }
    }
}
