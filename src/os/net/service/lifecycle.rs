//! Serialized SCM `ServiceController` lifecycle manager.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};
use std::sync::Mutex;

pub use super::state::{ServiceControl, ServiceState};

#[cfg(windows)]
use super::scm_ffi::SetServiceStatus;
use super::scm_ffi::{
    ERROR_CALL_NOT_IMPLEMENTED, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_STATUS,
    SERVICE_STATUS_HANDLE, SERVICE_WIN32_OWN_PROCESS,
};
use crate::os::net::{validate_win32_str, OsNetError, OsNetResult};
use crate::os::win32::ffi::constants::ERROR_SUCCESS;

/// Thread-safe SCM service lifecycle controller (works standalone and under Windows SCM).
#[repr(align(64))]
pub struct ServiceController {
    state: AtomicU8,
    stop_requested: AtomicBool,
    checkpoint: AtomicU32,
    pub(super) status_handle: AtomicUsize,
    transition_lock: Mutex<()>,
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
            transition_lock: Mutex::new(()),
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

    /// Atomically serializes validation, checkpoint advance, `SetServiceStatus`, and state update.
    pub fn transition(&self, next: ServiceState, wait_hint_ms: u32, exit_code: u32) -> OsNetResult<()> {
        let _guard = self.transition_lock.lock().unwrap_or_else(|e| e.into_inner());
        let cur = self.state();
        if !cur.can_transition_to(next) {
            return Err(OsNetError::InvalidState("illegal service lifecycle transition"));
        }
        let prev_cp = self.checkpoint.load(Ordering::Relaxed);
        let status = self.build_status(next, wait_hint_ms, exit_code);
        let raw_handle = self.status_handle.load(Ordering::Acquire) as SERVICE_STATUS_HANDLE;
        #[cfg(windows)]
        if !raw_handle.is_null() && unsafe { SetServiceStatus(raw_handle, &status) } == 0 {
            self.checkpoint.store(prev_cp, Ordering::Relaxed);
            return Err(OsNetError::last_error("SetServiceStatus"));
        }
        let _ = (prev_cp, status, raw_handle);
        if next == ServiceState::Starting {
            self.stop_requested.store(false, Ordering::Release);
        }
        self.state.store(next as u8, Ordering::Release);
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
}
