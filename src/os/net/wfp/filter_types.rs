//! ABI-exact `#[repr(C)]` WFP filter, condition, value, and action structs (`fwpmtypes.h`).

#![allow(non_camel_case_types, non_snake_case)]

use core::ptr;

use super::guids::{FWP_EMPTY, FWP_UINT8};
use super::types::{
    FWPM_DISPLAY_DATA0, FWP_BYTE_BLOB, FWP_V4_ADDR_AND_MASK, FWP_V6_ADDR_AND_MASK,
};
use crate::os::win32::ffi::types::{GUID, LPVOID};

/// Prevents lower-priority sublayers from overriding this filter's terminating action.
pub const FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT: u32 = 0x0000_0002;

/// Tagged union payload for `FWP_VALUE0`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union FWP_VALUE0_UNION {
    pub uint8: u8,
    pub uint16: u16,
    pub uint32: u32,
    pub uint64: *mut u64,
    pub ptr: LPVOID,
}

impl FWP_VALUE0_UNION {
    /// Zero-initializes all union bytes before setting `uint8` (no uninitialized FFI padding).
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        let mut u = Self { ptr: ptr::null_mut() };
        u.uint8 = v;
        u
    }
}

/// `FWP_VALUE0` typed filter weight or option value.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FWP_VALUE0 {
    pub r#type: u32,
    pub value: FWP_VALUE0_UNION,
}

impl FWP_VALUE0 {
    #[inline]
    pub const fn empty() -> Self {
        Self { r#type: FWP_EMPTY, value: FWP_VALUE0_UNION { ptr: ptr::null_mut() } }
    }

    #[inline]
    pub const fn uint8(v: u8) -> Self {
        Self { r#type: FWP_UINT8, value: FWP_VALUE0_UNION::from_u8(v) }
    }
}

/// Tagged union payload for `FWP_CONDITION_VALUE0`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union FWP_CONDITION_VALUE0_UNION {
    pub uint8: u8,
    pub uint16: u16,
    pub uint32: u32,
    pub uint64: *mut u64,
    pub byteBlob: *mut FWP_BYTE_BLOB,
    pub v4AddrMask: *mut FWP_V4_ADDR_AND_MASK,
    pub v6AddrMask: *mut FWP_V6_ADDR_AND_MASK,
    pub ptr: LPVOID,
}

impl FWP_CONDITION_VALUE0_UNION {
    #[inline]
    pub const fn zeroed() -> Self { Self { ptr: ptr::null_mut() } }
    #[inline]
    pub const fn from_u8(v: u8) -> Self { let mut u = Self::zeroed(); u.uint8 = v; u }
    #[inline]
    pub const fn from_u16(v: u16) -> Self { let mut u = Self::zeroed(); u.uint16 = v; u }
    #[inline]
    pub const fn from_u32(v: u32) -> Self { let mut u = Self::zeroed(); u.uint32 = v; u }
}

/// `FWP_CONDITION_VALUE0` match operand.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FWP_CONDITION_VALUE0 {
    pub r#type: u32,
    pub value: FWP_CONDITION_VALUE0_UNION,
}

/// `FWPM_FILTER_CONDITION0` single condition predicate.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FWPM_FILTER_CONDITION0 {
    pub fieldKey: GUID,
    pub matchType: u32,
    pub conditionValue: FWP_CONDITION_VALUE0,
}

/// Action union for `FWPM_ACTION0`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union FWPM_ACTION0_UNION {
    pub filterType: GUID,
    pub calloutKey: GUID,
}

/// `FWPM_ACTION0` terminating permit/block action.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FWPM_ACTION0 {
    pub r#type: u32,
    pub data: FWPM_ACTION0_UNION,
}

/// Raw context / provider context union for `FWPM_FILTER0`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union FWPM_FILTER0_CONTEXT {
    pub rawContext: u64,
    pub providerContextKey: GUID,
}

/// `FWPM_FILTER0` filter rule passed to `FwpmFilterAdd0`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FWPM_FILTER0 {
    pub filterKey: GUID,
    pub displayData: FWPM_DISPLAY_DATA0,
    pub flags: u32,
    pub providerKey: *mut GUID,
    pub providerData: FWP_BYTE_BLOB,
    pub layerKey: GUID,
    pub subLayerKey: GUID,
    pub weight: FWP_VALUE0,
    pub numFilterConditions: u32,
    pub filterCondition: *mut FWPM_FILTER_CONDITION0,
    pub action: FWPM_ACTION0,
    pub context: FWPM_FILTER0_CONTEXT,
    pub reserved: *mut GUID,
    pub filterId: u64,
    pub effectiveWeight: FWP_VALUE0,
}
