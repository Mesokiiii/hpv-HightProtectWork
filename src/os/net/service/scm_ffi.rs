//! Minimal `advapi32.dll` Service Control Manager (SCM) FFI bindings (`winsvc.h`).

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

use core::ptr;

#[cfg(windows)]
use crate::os::win32::ffi::types::{BOOL, LPCWSTR};
use crate::os::win32::ffi::types::{DWORD, HANDLE, LPVOID, LPWSTR};

pub type SC_HANDLE = HANDLE;
pub type SERVICE_STATUS_HANDLE = HANDLE;

pub type LPSERVICE_MAIN_FUNCTIONW = unsafe extern "system" fn(DWORD, *mut LPWSTR);
pub type LPHANDLER_FUNCTION_EX = unsafe extern "system" fn(DWORD, DWORD, LPVOID, LPVOID) -> DWORD;

// Service Type & State Constants
pub const SERVICE_WIN32_OWN_PROCESS: DWORD = 0x0000_0010;

pub const SERVICE_STOPPED: DWORD = 0x0000_0001;
pub const SERVICE_START_PENDING: DWORD = 0x0000_0002;
pub const SERVICE_STOP_PENDING: DWORD = 0x0000_0003;
pub const SERVICE_RUNNING: DWORD = 0x0000_0004;

// Controls Accepted & Control Codes
pub const SERVICE_ACCEPT_STOP: DWORD = 0x0000_0001;
pub const SERVICE_ACCEPT_SHUTDOWN: DWORD = 0x0000_0004;

pub const SERVICE_CONTROL_STOP: DWORD = 0x0000_0001;
pub const SERVICE_CONTROL_INTERROGATE: DWORD = 0x0000_0004;
pub const SERVICE_CONTROL_SHUTDOWN: DWORD = 0x0000_0005;

// Access Rights & Error Codes
pub const SC_MANAGER_CONNECT: DWORD = 0x0001;
pub const SERVICE_QUERY_STATUS: DWORD = 0x0004;
pub const SERVICE_START: DWORD = 0x0010;
pub const SERVICE_STOP: DWORD = 0x0020;

pub const ERROR_CALL_NOT_IMPLEMENTED: DWORD = 120;
pub const ERROR_SERVICE_DOES_NOT_EXIST: DWORD = 1060;

/// Win32 `SERVICE_STATUS` struct (`winsvc.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SERVICE_STATUS {
    pub dwServiceType: DWORD,
    pub dwCurrentState: DWORD,
    pub dwControlsAccepted: DWORD,
    pub dwWin32ExitCode: DWORD,
    pub dwServiceSpecificExitCode: DWORD,
    pub dwCheckPoint: DWORD,
    pub dwWaitHint: DWORD,
}

/// Win32 `SERVICE_TABLE_ENTRYW` struct (`winsvc.h`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SERVICE_TABLE_ENTRYW {
    pub lpServiceName: LPWSTR,
    pub lpServiceProc: Option<LPSERVICE_MAIN_FUNCTIONW>,
}

impl SERVICE_TABLE_ENTRYW {
    #[inline]
    pub const fn null_terminator() -> Self {
        Self { lpServiceName: ptr::null_mut(), lpServiceProc: None }
    }
}

#[cfg(windows)]
#[link(name = "advapi32")]
extern "system" {
    pub fn OpenSCManagerW(lpMachineName: LPCWSTR, lpDatabaseName: LPCWSTR, dwDesiredAccess: DWORD) -> SC_HANDLE;
    pub fn OpenServiceW(hSCManager: SC_HANDLE, lpServiceName: LPCWSTR, dwDesiredAccess: DWORD) -> SC_HANDLE;
    pub fn CloseServiceHandle(hSCObject: SC_HANDLE) -> BOOL;
    pub fn StartServiceCtrlDispatcherW(lpServiceStartTable: *const SERVICE_TABLE_ENTRYW) -> BOOL;
    pub fn RegisterServiceCtrlHandlerExW(
        lpServiceName: LPCWSTR,
        lpHandlerProc: LPHANDLER_FUNCTION_EX,
        lpContext: LPVOID,
    ) -> SERVICE_STATUS_HANDLE;
    pub fn SetServiceStatus(hServiceStatus: SERVICE_STATUS_HANDLE, lpServiceStatus: *const SERVICE_STATUS) -> BOOL;
}

/// RAII wrapper ensuring SCM / service handles are released via `CloseServiceHandle`.
pub struct ScHandle(SC_HANDLE);

impl ScHandle {
    #[inline]
    pub fn from_raw(handle: SC_HANDLE) -> Option<Self> {
        if handle.is_null() { None } else { Some(Self(handle)) }
    }

    #[inline]
    pub const fn raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[cfg(windows)]
            // SAFETY: Handle was returned by `OpenSCManagerW` or `OpenServiceW`.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}
