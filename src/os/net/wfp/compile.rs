//! Stack-pinned compiler lowering high-level `WfpRuleSpec` into ABI-exact `FWPM_FILTER0`.

use core::ptr;
use std::net::{IpAddr, Ipv4Addr};

use super::ffi::{
    FWPM_ACTION0, FWPM_ACTION0_UNION, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER0_CONTEXT, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_UNION, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT16, FWP_UINT32,
    FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_V6_ADDR_MASK, FWP_VALUE0,
};
use super::filters::{WfpAction, WfpIpVersion, WfpRuleKind, WfpRuleSpec};
use super::session::WfpDynamicSession;
use crate::os::net::OsNetResult;
use crate::os::win32::ffi::types::{to_wide_null, GUID};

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

#[inline]
const fn make_cond(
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
const fn empty_cond() -> FWPM_FILTER_CONDITION0 {
    make_cond(GUID::zeroed(), FWP_MATCH_EQUAL, 0, FWP_CONDITION_VALUE0_UNION { ptr: ptr::null_mut() })
}

/// Compiles `rule` with zero-heap stack storage for condition operands and installs it live.
pub(crate) fn apply_rule(
    session: &WfpDynamicSession,
    sublayer_key: GUID,
    rule: &WfpRuleSpec,
) -> OsNetResult<u64> {
    let mut wide_name = to_wide_null(&rule.name);
    let mut conds = [empty_cond(); 3];
    let mut count = 0usize;
    let mut luid_slot: u64;
    let mut v4_slot: FWP_V4_ADDR_AND_MASK;
    let mut v6_slot: FWP_V6_ADDR_AND_MASK;

    match rule.kind {
        WfpRuleKind::AllowLoopback { .. } => {
            conds[0] = make_cond(
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_UNION { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK },
            );
            count = 1;
        }
        WfpRuleKind::AllowInterfaceLuid { luid, .. } => {
            luid_slot = luid;
            conds[0] = make_cond(
                FWPM_CONDITION_IP_LOCAL_INTERFACE,
                FWP_MATCH_EQUAL,
                FWP_UINT64,
                FWP_CONDITION_VALUE0_UNION { uint64: &mut luid_slot },
            );
            count = 1;
        }
        WfpRuleKind::AllowRemoteIp { ip, prefix_len, port, proto } => {
            conds[0] = match ip {
                IpAddr::V4(v4) => {
                    v4_slot = FWP_V4_ADDR_AND_MASK { addr: ipv4_to_wfp_host_u32(v4), mask: ipv4_prefix_mask(prefix_len) };
                    make_cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_UNION { v4AddrMask: &mut v4_slot })
                }
                IpAddr::V6(v6) => {
                    v6_slot = FWP_V6_ADDR_AND_MASK { addr: v6.octets(), prefixLength: prefix_len };
                    make_cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, FWP_CONDITION_VALUE0_UNION { v6AddrMask: &mut v6_slot })
                }
            };
            count = 1;
            if let Some(p) = proto {
                conds[count] = make_cond(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8, FWP_CONDITION_VALUE0_UNION { uint8: p });
                count += 1;
            }
            if let Some(rp) = port {
                conds[count] = make_cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_UNION { uint16: rp });
                count += 1;
            }
        }
        WfpRuleKind::BlockDnsLeak { proto, .. } => {
            conds[0] = make_cond(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8, FWP_CONDITION_VALUE0_UNION { uint8: proto });
            conds[1] = make_cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_UNION { uint16: 53 });
            count = 2;
        }
        WfpRuleKind::BlockAllEgress { .. } => {}
    }

    let layer_key = match rule.ip_version() {
        WfpIpVersion::V4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WfpIpVersion::V6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    };
    let action_ty = match rule.action {
        WfpAction::Permit => FWP_ACTION_PERMIT,
        WfpAction::Block => FWP_ACTION_BLOCK,
    };
    let filter = FWPM_FILTER0 {
        filterKey: GUID::zeroed(),
        displayData: FWPM_DISPLAY_DATA0 { name: wide_name.as_mut_ptr(), description: ptr::null_mut() },
        flags: 0,
        providerKey: ptr::null_mut(),
        providerData: FWP_BYTE_BLOB::zeroed(),
        layerKey: layer_key,
        subLayerKey: sublayer_key,
        weight: FWP_VALUE0::uint8(rule.weight),
        numFilterConditions: count as u32,
        filterCondition: if count == 0 { ptr::null_mut() } else { conds.as_mut_ptr() },
        action: FWPM_ACTION0 { r#type: action_ty, data: FWPM_ACTION0_UNION { filterType: GUID::zeroed() } },
        context: FWPM_FILTER0_CONTEXT { rawContext: 0 },
        reserved: ptr::null_mut(),
        filterId: 0,
        effectiveWeight: FWP_VALUE0::empty(),
    };
    session.add_filter_raw(&filter)
}
