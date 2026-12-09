//! ABI layout verification tests matching Windows 10/11 SDK headers byte-for-byte.

use core::mem;
use std::net::Ipv4Addr;

use crate::os::net::proxy::wininet_ffi::{
    INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
    INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTION_LISTW,
    PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
};
use crate::os::net::service::scm_ffi::SERVICE_STATUS;
use crate::os::net::wfp::compile::{ipv4_prefix_mask, ipv4_to_wfp_host_u32};
#[cfg(windows)]
use crate::os::net::wfp::ffi::FwpuclntApi;
use crate::os::net::wfp::ffi::{
    FWPM_ACTION0, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_BYTE_BLOB, FWP_CONDITION_VALUE0, FWP_VALUE0,
};

#[test]
fn win32_constants_match_sdk() {
    assert_eq!(FWPM_SESSION_FLAG_DYNAMIC, 0x0000_0001);
    assert_eq!(INTERNET_OPTION_REFRESH, 37);
    assert_eq!(INTERNET_OPTION_SETTINGS_CHANGED, 39);
    assert_eq!(INTERNET_OPTION_PER_CONNECTION_OPTION, 75);
    assert_eq!(PROXY_TYPE_DIRECT, 1);
    assert_eq!(PROXY_TYPE_PROXY, 2);
}

#[cfg(target_pointer_width = "64")]
#[test]
fn x64_struct_layouts_match_windows_sdk() {
    assert_eq!(mem::size_of::<FWPM_DISPLAY_DATA0>(), 16);
    assert_eq!(mem::size_of::<FWPM_SESSION0>(), 72);
    assert_eq!(mem::size_of::<FWP_BYTE_BLOB>(), 16);
    assert_eq!(mem::size_of::<FWPM_SUBLAYER0>(), 72);
    assert_eq!(mem::size_of::<FWP_VALUE0>(), 16);
    assert_eq!(mem::size_of::<FWP_CONDITION_VALUE0>(), 16);
    assert_eq!(mem::size_of::<FWPM_FILTER_CONDITION0>(), 40);
    assert_eq!(mem::size_of::<FWPM_ACTION0>(), 20);
    assert_eq!(mem::size_of::<FWPM_FILTER0>(), 200);
    assert_eq!(mem::size_of::<INTERNET_PER_CONN_OPTIONW>(), 16);
    assert_eq!(mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>(), 32);
    assert_eq!(mem::size_of::<SERVICE_STATUS>(), 28);
}

#[test]
fn wfp_ipv4_host_order_encoding_and_masks() {
    assert_eq!(ipv4_to_wfp_host_u32(Ipv4Addr::new(192, 168, 1, 10)), 0xC0A8_010A);
    assert_eq!(ipv4_prefix_mask(0), 0x0000_0000);
    assert_eq!(ipv4_prefix_mask(8), 0xFF00_0000);
    assert_eq!(ipv4_prefix_mask(24), 0xFFFF_FF00);
    assert_eq!(ipv4_prefix_mask(32), 0xFFFF_FFFF);
}

#[cfg(windows)]
#[test]
fn dynamic_fwpuclnt_dll_loads_read_only() {
    // Pure read-only System32 DLL symbol resolution (does not open BFE or require Admin).
    let api = FwpuclntApi::load().expect("System32 fwpuclnt.dll must resolve all WFP symbols");
    drop(api);
}
