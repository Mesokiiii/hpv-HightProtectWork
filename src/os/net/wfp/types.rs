//! ABI-exact `#[repr(C)]` WFP session, sublayer, and address-mask structs (`fwpmtypes.h`).

#![allow(non_camel_case_types, non_snake_case)]

use core::ptr;

pub use super::filter_types::{
    FWPM_ACTION0, FWPM_ACTION0_UNION, FWPM_FILTER0, FWPM_FILTER0_CONTEXT, FWPM_FILTER_CONDITION0,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_UNION, FWP_VALUE0, FWP_VALUE0_UNION,
};

use crate::os::win32::ffi::types::{BOOL, DWORD, GUID, LPVOID, LPWSTR};

/// `FWPM_DISPLAY_DATA0` human-readable name and description.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FWPM_DISPLAY_DATA0 {
    pub name: LPWSTR,
    pub description: LPWSTR,
}

impl FWPM_DISPLAY_DATA0 {
    #[inline]
    pub const fn zeroed() -> Self {
        Self { name: ptr::null_mut(), description: ptr::null_mut() }
    }
}

/// `FWPM_SESSION0` parameters for `FwpmEngineOpen0` (supports `FWPM_SESSION_FLAG_DYNAMIC`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FWPM_SESSION0 {
    pub sessionKey: GUID,
    pub displayData: FWPM_DISPLAY_DATA0,
    pub flags: u32,
    pub txnWaitTimeoutInMSec: u32,
    pub processId: DWORD,
    pub sid: LPVOID,
    pub username: LPWSTR,
    pub kernelMode: BOOL,
}

impl FWPM_SESSION0 {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            sessionKey: GUID::zeroed(),
            displayData: FWPM_DISPLAY_DATA0::zeroed(),
            flags: 0,
            txnWaitTimeoutInMSec: 0,
            processId: 0,
            sid: ptr::null_mut(),
            username: ptr::null_mut(),
            kernelMode: 0,
        }
    }
}

/// `FWP_BYTE_BLOB` counted byte pointer.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FWP_BYTE_BLOB {
    pub size: u32,
    pub data: *mut u8,
}

impl FWP_BYTE_BLOB {
    #[inline]
    pub const fn zeroed() -> Self {
        Self { size: 0, data: ptr::null_mut() }
    }
}

/// `FWPM_SUBLAYER0` descriptor registered inside a WFP session.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FWPM_SUBLAYER0 {
    pub subLayerKey: GUID,
    pub displayData: FWPM_DISPLAY_DATA0,
    pub flags: u32,
    pub providerKey: *mut GUID,
    pub providerData: FWP_BYTE_BLOB,
    pub weight: u16,
}

/// `FWP_V4_ADDR_AND_MASK` (`addr` and `mask` are in HOST byte order per Windows WFP spec).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FWP_V4_ADDR_AND_MASK {
    pub addr: u32,
    pub mask: u32,
}

/// `FWP_V6_ADDR_AND_MASK` (`addr` is 16 bytes in network byte order, `prefixLength` in `0..=128`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FWP_V6_ADDR_AND_MASK {
    pub addr: [u8; 16],
    pub prefixLength: u8,
}
