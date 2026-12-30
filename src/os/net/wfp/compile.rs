//! Stack-pinned compiler lowering high-level `WfpRuleSpec` into ABI-exact `FWPM_FILTER0`.

use core::ptr;

use super::app_id::WfpAppIdBlob;
pub use super::compile_conds::{ipv4_prefix_mask, ipv4_to_wfp_host_u32};
use super::compile_conds::{
    cond_app_id, cond_icmp_type, cond_local_port, cond_loopback, cond_luid, cond_proto,
    cond_remote_cidr, cond_remote_port, empty_cond, layer_guid,
};
use super::ffi::{
    FWPM_ACTION0, FWPM_ACTION0_UNION, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER0_CONTEXT,
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_V4_ADDR_AND_MASK, FWP_V6_ADDR_AND_MASK,
    FWP_VALUE0, IPPROTO_ICMPV6, IPPROTO_UDP,
};
use super::filter_types::FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
use super::filters::{WfpAction, WfpIpVersion, WfpRuleKind, WfpRuleSpec};
use super::session::WfpDynamicSession;
use crate::os::net::OsNetResult;
use crate::os::win32::ffi::types::{to_wide_null, GUID};

/// Compiles `rule` with stack-pinned condition operands (and RAII AppId blob) and installs it live.
pub(crate) fn apply_rule(
    session: &WfpDynamicSession,
    sublayer_key: GUID,
    rule: &WfpRuleSpec,
) -> OsNetResult<u64> {
    let mut wide_name = to_wide_null(&rule.name);
    let mut conds = [empty_cond(); 4];
    let mut count = 0usize;
    let mut luid_slot: u64;
    let mut v4_slot = FWP_V4_ADDR_AND_MASK { addr: 0, mask: 0 };
    let mut v6_slot = FWP_V6_ADDR_AND_MASK { addr: [0; 16], prefixLength: 0 };
    let mut _app_blob: Option<WfpAppIdBlob<'_>> = None;

    match &rule.kind {
        WfpRuleKind::AllowLoopback { .. } => {
            conds[0] = cond_loopback();
            count = 1;
        }
        WfpRuleKind::AllowInterfaceLuid { luid, .. } => {
            luid_slot = *luid;
            conds[0] = cond_luid(&mut luid_slot);
            count = 1;
        }
        WfpRuleKind::AllowRemoteIp { ip, prefix_len, port, proto, .. } => {
            conds[0] = cond_remote_cidr(*ip, *prefix_len, &mut v4_slot, &mut v6_slot);
            count = 1;
            if let Some(p) = *proto {
                conds[count] = cond_proto(p);
                count += 1;
            }
            if let Some(rp) = *port {
                conds[count] = cond_remote_port(rp);
                count += 1;
            }
        }
        WfpRuleKind::AllowApp { exe_path, remote_cidr, .. } => {
            let blob = session.resolve_app_id(exe_path)?;
            conds[0] = cond_app_id(blob.as_mut_ptr());
            _app_blob = Some(blob);
            count = 1;
            if let Some((ip, prefix_len)) = *remote_cidr {
                conds[1] = cond_remote_cidr(ip, prefix_len, &mut v4_slot, &mut v6_slot);
                count = 2;
            }
        }
        WfpRuleKind::AllowDhcp { ip_version, remote_cidr, .. } => {
            let (local_p, remote_p) = match ip_version {
                WfpIpVersion::V4 => (68u16, 67u16),
                WfpIpVersion::V6 => (546u16, 547u16),
            };
            conds[0] = cond_proto(IPPROTO_UDP);
            conds[1] = cond_local_port(local_p);
            conds[2] = cond_remote_port(remote_p);
            count = 3;
            if let Some((ip, prefix_len)) = *remote_cidr {
                conds[3] = cond_remote_cidr(ip, prefix_len, &mut v4_slot, &mut v6_slot);
                count = 4;
            }
        }
        WfpRuleKind::AllowIcmpv6Ndp { icmp_type, remote_cidr, .. } => {
            conds[0] = cond_proto(IPPROTO_ICMPV6);
            conds[1] = cond_icmp_type(*icmp_type);
            count = 2;
            if let Some((ip, prefix_len)) = *remote_cidr {
                conds[2] = cond_remote_cidr(ip, prefix_len, &mut v4_slot, &mut v6_slot);
                count = 3;
            }
        }
        WfpRuleKind::BlockDnsLeak { proto, port, .. } => {
            conds[0] = cond_proto(*proto);
            conds[1] = cond_remote_port(*port);
            count = 2;
        }
        WfpRuleKind::BlockAllEgress { .. } => {}
    }

    let (action_ty, filter_flags) = match rule.action {
        WfpAction::Permit => (FWP_ACTION_PERMIT, 0),
        WfpAction::Block => (FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT),
    };
    let filter = FWPM_FILTER0 {
        filterKey: GUID::zeroed(),
        displayData: FWPM_DISPLAY_DATA0 { name: wide_name.as_mut_ptr(), description: ptr::null_mut() },
        flags: filter_flags,
        providerKey: ptr::null_mut(),
        providerData: FWP_BYTE_BLOB::zeroed(),
        layerKey: layer_guid(rule.ip_version(), rule.direction()),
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
    // `_app_blob` remains alive until after `FwpmFilterAdd0` returns.
    session.add_filter_raw(&filter)
}
