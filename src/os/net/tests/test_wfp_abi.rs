//! ABI layout, field-offset, AppId path, GUID, and WFP error verification tests (Windows 10/11 SDK).

use core::mem::{self, align_of, offset_of, size_of};
use std::net::Ipv4Addr;
use std::path::Path;

use crate::os::net::proxy::wininet_ffi::{
    INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
    INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTION_LISTW,
    PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
};
use crate::os::net::service::scm_ffi::SERVICE_STATUS;
use crate::os::net::wfp::app_id::normalize_wfp_app_path;
use crate::os::net::wfp::compile::{ipv4_prefix_mask, ipv4_to_wfp_host_u32};
use crate::os::net::wfp::filter_types::FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
use crate::os::net::wfp::errors::{
    check_wfp, format_wfp_error, E_ACCESSDENIED, ERROR_SERVICE_NOT_ACTIVE, FWP_E_ALREADY_EXISTS,
    RPC_S_SERVER_UNAVAILABLE,
};
#[cfg(windows)]
use crate::os::net::wfp::ffi::FwpuclntApi;
use crate::os::net::wfp::ffi::{
    generate_dynamic_sublayer_guid, FWPM_ACTION0, FWPM_CONDITION_ICMP_TYPE,
    FWPM_CONDITION_IP_LOCAL_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_VALUE0, FWP_V4_ADDR_AND_MASK, FWP_V6_ADDR_AND_MASK, FWP_VALUE0, IPPROTO_ICMPV6,
};
use crate::os::net::OsNetError;

#[test]
fn win32_constants_match_sdk() {
    assert_eq!(FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, 0x0000_0002);
    assert_eq!(FWPM_SESSION_FLAG_DYNAMIC, 0x0000_0001);
    assert_eq!(FWP_BYTE_BLOB_TYPE, 12);
    assert_eq!(IPPROTO_ICMPV6, 58);
    assert_eq!(FWPM_CONDITION_ICMP_TYPE, FWPM_CONDITION_IP_LOCAL_PORT);
    assert_eq!(INTERNET_OPTION_REFRESH, 37);
    assert_eq!(INTERNET_OPTION_SETTINGS_CHANGED, 39);
    assert_eq!(INTERNET_OPTION_PER_CONNECTION_OPTION, 75);
    assert_eq!(PROXY_TYPE_DIRECT, 1);
    assert_eq!(PROXY_TYPE_PROXY, 2);
}

#[cfg(target_pointer_width = "64")]
#[test]
fn x64_struct_layouts_and_offsets_match_windows_sdk() {
    assert_eq!((size_of::<FWPM_DISPLAY_DATA0>(), align_of::<FWPM_DISPLAY_DATA0>()), (16, 8));
    assert_eq!((size_of::<FWPM_SESSION0>(), align_of::<FWPM_SESSION0>()), (72, 8));
    assert_eq!((offset_of!(FWPM_SESSION0, displayData), offset_of!(FWPM_SESSION0, flags)), (16, 32));
    assert_eq!((offset_of!(FWPM_SESSION0, sid), offset_of!(FWPM_SESSION0, kernelMode)), (48, 64));
    assert_eq!((size_of::<FWP_BYTE_BLOB>(), align_of::<FWP_BYTE_BLOB>()), (16, 8));
    assert_eq!((size_of::<FWPM_SUBLAYER0>(), align_of::<FWPM_SUBLAYER0>()), (72, 8));
    assert_eq!((offset_of!(FWPM_SUBLAYER0, providerKey), offset_of!(FWPM_SUBLAYER0, weight)), (40, 64));
    assert_eq!((size_of::<FWP_V4_ADDR_AND_MASK>(), align_of::<FWP_V4_ADDR_AND_MASK>()), (8, 4));
    assert_eq!((size_of::<FWP_V6_ADDR_AND_MASK>(), align_of::<FWP_V6_ADDR_AND_MASK>()), (17, 1));
    assert_eq!((size_of::<FWP_VALUE0>(), offset_of!(FWP_VALUE0, value)), (16, 8));
    assert_eq!((size_of::<FWP_CONDITION_VALUE0>(), offset_of!(FWP_CONDITION_VALUE0, value)), (16, 8));
    assert_eq!((size_of::<FWPM_FILTER_CONDITION0>(), offset_of!(FWPM_FILTER_CONDITION0, conditionValue)), (40, 24));
    assert_eq!((size_of::<FWPM_ACTION0>(), align_of::<FWPM_ACTION0>()), (20, 4));
    assert_eq!((size_of::<FWPM_FILTER0>(), align_of::<FWPM_FILTER0>()), (200, 8));
    assert_eq!(offset_of!(FWPM_FILTER0, layerKey), 64);
    assert_eq!(offset_of!(FWPM_FILTER0, weight), 96);
    assert_eq!(offset_of!(FWPM_FILTER0, filterCondition), 120);
    assert_eq!(offset_of!(FWPM_FILTER0, action), 128);
    assert_eq!(offset_of!(FWPM_FILTER0, context), 152);
    assert_eq!(offset_of!(FWPM_FILTER0, filterId), 176);
    assert_eq!(offset_of!(FWPM_FILTER0, effectiveWeight), 184);
    assert_eq!(size_of::<INTERNET_PER_CONN_OPTIONW>(), 16);
    assert_eq!(size_of::<INTERNET_PER_CONN_OPTION_LISTW>(), 32);
    assert_eq!(size_of::<SERVICE_STATUS>(), 28);
}

#[test]
fn wfp_ipv4_host_order_encoding_masks_and_zero_padded_unions() {
    assert_eq!(ipv4_to_wfp_host_u32(Ipv4Addr::new(192, 168, 1, 10)), 0xC0A8_010A);
    assert_eq!(ipv4_prefix_mask(0), 0x0000_0000);
    assert_eq!(ipv4_prefix_mask(8), 0xFF00_0000);
    assert_eq!(ipv4_prefix_mask(24), 0xFFFF_FF00);
    assert_eq!(ipv4_prefix_mask(32), 0xFFFF_FFFF);
    let w = FWP_VALUE0::uint8(12);
    // Verify upper union bytes are deterministically zeroed (no uninit stack bytes).
    let raw_bytes: [u8; 8] = unsafe { mem::transmute_copy(&w.value) };
    assert_eq!(raw_bytes[0], 12);
    assert_eq!(&raw_bytes[1..], &[0u8; 7]);
}

#[test]
fn dynamic_sublayer_guids_app_paths_and_error_decoding() {
    let g1 = generate_dynamic_sublayer_guid();
    let g2 = generate_dynamic_sublayer_guid();
    assert_ne!(g1, g2);
    assert_eq!((g1.Data3 >> 12) & 0xF, 4); // RFC 4122 v4
    assert_eq!(g1.Data4[0] & 0xC0, 0x80); // RFC 4122 variant

    assert_eq!(normalize_wfp_app_path(Path::new(r"\\?\C:\bin\xray.exe")).unwrap(), r"C:\bin\xray.exe");
    assert_eq!(normalize_wfp_app_path(Path::new(r"\\?\UNC\srv\share\xray.exe")).unwrap(), r"\\srv\share\xray.exe");
    assert!(normalize_wfp_app_path(Path::new(r"\\?\GLOBALROOT\Device\HarddiskVolume1\xray.exe")).is_err());
    assert!(normalize_wfp_app_path(Path::new(r"\\?\globalroot\x")).is_err());
    assert!(normalize_wfp_app_path(Path::new("")).is_err());

    let e_acc = check_wfp("FwpmEngineOpen0", E_ACCESSDENIED).unwrap_err();
    assert!(matches!(e_acc, OsNetError::AccessDenied("FwpmEngineOpen0")));
    assert!(format_wfp_error(&e_acc).starts_with("KS_NEEDS_ADMIN:"));

    let e_bfe = check_wfp("FwpmEngineOpen0", ERROR_SERVICE_NOT_ACTIVE).unwrap_err();
    assert!(format_wfp_error(&e_bfe).starts_with("WFP_BFE_UNAVAILABLE:"));
    let e_rpc = check_wfp("FwpmEngineOpen0", RPC_S_SERVER_UNAVAILABLE).unwrap_err();
    assert!(format_wfp_error(&e_rpc).starts_with("WFP_BFE_UNAVAILABLE:"));

    let e_dup = check_wfp("FwpmSubLayerAdd0", FWP_E_ALREADY_EXISTS).unwrap_err();
    assert!(format_wfp_error(&e_dup).contains("FWP_E_ALREADY_EXISTS"));
}

#[cfg(windows)]
#[test]
fn dynamic_fwpuclnt_dll_loads_read_only() {
    // Pure read-only System32 DLL symbol resolution (including AppId + FreeMemory).
    let api = FwpuclntApi::load().expect("System32 fwpuclnt.dll must resolve all WFP symbols");
    drop(api);
}
