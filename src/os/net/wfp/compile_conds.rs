//! Stack-pinned WFP condition constructors and ALE layer selector (`compile.rs` helper).

use std::net::{IpAddr, Ipv4Addr};

use super::ffi::{
    FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_ICMP_TYPE,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_UNION, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT16, FWP_UINT32,
    FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_V6_ADDR_MASK,
};
use super::filters::{WfpDirection, WfpIpVersion};
use crate::os::win32::ffi::types::GUID;

/// Converts an IPv4 CIDR prefix length (`0..=32`) to a host-byte-order bitmask for WFP.
#[inline]
pub const fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 { 0 } else if prefix_len >= 32 { u32::MAX } else { u32::MAX << (32 - prefix_len) }
}

/// Converts an `Ipv4Addr` to host-byte-order `u32` as required by `FWP_V4_ADDR_AND_MASK`.
#[inline]
pub const fn ipv4_to_wfp_host_u32(ip: Ipv4Addr) -> u32 {
    u32::from_be_bytes(ip.octets())
}

/// Maps `(WfpIpVersion, WfpDirection)` to the corresponding ALE authorization layer GUID.
#[inline]
pub const fn layer_guid(ip_version: WfpIpVersion, direction: WfpDirection) -> GUID {
    match (ip_version, direction) {
        (WfpIpVersion::V4, WfpDirection::Outbound) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        (WfpIpVersion::V6, WfpDirection::Outbound) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        (WfpIpVersion::V4, WfpDirection::Inbound) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        (WfpIpVersion::V6, WfpDirection::Inbound) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

#[inline]
pub const fn make_cond(
    field_key: GUID,
    match_type: u32,
    ty: u32,
    val: FWP_CONDITION_VALUE0_UNION,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field_key,
        matchType: match_type,
        conditionValue: FWP_CONDITION_VALUE0 { r#type: ty, value: val },
    }
}

#[inline]
pub const fn empty_cond() -> FWPM_FILTER_CONDITION0 {
    make_cond(GUID::zeroed(), FWP_MATCH_EQUAL, 0, FWP_CONDITION_VALUE0_UNION::zeroed())
}

#[inline]
pub const fn cond_loopback() -> FWPM_FILTER_CONDITION0 {
    make_cond(
        FWPM_CONDITION_FLAGS,
        FWP_MATCH_FLAGS_ALL_SET,
        FWP_UINT32,
        FWP_CONDITION_VALUE0_UNION::from_u32(FWP_CONDITION_FLAG_IS_LOOPBACK),
    )
}

#[inline]
pub const fn cond_luid(luid_ptr: *mut u64) -> FWPM_FILTER_CONDITION0 {
    make_cond(
        FWPM_CONDITION_IP_LOCAL_INTERFACE,
        FWP_MATCH_EQUAL,
        FWP_UINT64,
        FWP_CONDITION_VALUE0_UNION { uint64: luid_ptr },
    )
}

#[inline]
pub const fn cond_app_id(blob_ptr: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    make_cond(
        FWPM_CONDITION_ALE_APP_ID,
        FWP_MATCH_EQUAL,
        FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_VALUE0_UNION { byteBlob: blob_ptr },
    )
}

#[inline]
pub const fn cond_proto(proto: u8) -> FWPM_FILTER_CONDITION0 {
    make_cond(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8, FWP_CONDITION_VALUE0_UNION::from_u8(proto))
}

#[inline]
pub const fn cond_local_port(port: u16) -> FWPM_FILTER_CONDITION0 {
    make_cond(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_UNION::from_u16(port))
}

#[inline]
pub const fn cond_remote_port(port: u16) -> FWPM_FILTER_CONDITION0 {
    make_cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_UNION::from_u16(port))
}

#[inline]
pub const fn cond_icmp_type(icmp_type: u16) -> FWPM_FILTER_CONDITION0 {
    make_cond(FWPM_CONDITION_ICMP_TYPE, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_UNION::from_u16(icmp_type))
}

/// Populates `v4_slot` or `v6_slot` and returns a remote-address CIDR condition referencing it.
#[inline]
pub fn cond_remote_cidr(
    ip: IpAddr,
    prefix_len: u8,
    v4_slot: &mut FWP_V4_ADDR_AND_MASK,
    v6_slot: &mut FWP_V6_ADDR_AND_MASK,
) -> FWPM_FILTER_CONDITION0 {
    match ip {
        IpAddr::V4(v4) => {
            *v4_slot = FWP_V4_ADDR_AND_MASK { addr: ipv4_to_wfp_host_u32(v4), mask: ipv4_prefix_mask(prefix_len) };
            make_cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_UNION { v4AddrMask: v4_slot })
        }
        IpAddr::V6(v6) => {
            *v6_slot = FWP_V6_ADDR_AND_MASK { addr: v6.octets(), prefixLength: prefix_len };
            make_cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, FWP_CONDITION_VALUE0_UNION { v6AddrMask: v6_slot })
        }
    }
}
