//! Windows Filtering Platform constants, layer GUIDs, and condition field GUIDs (`fwpmu.h`).

#![allow(non_upper_case_globals)]

use core::sync::atomic::{AtomicU64, Ordering};

use crate::os::win32::entropy::random_array;
use crate::os::win32::ffi::types::GUID;

// Session & RPC Constants
pub const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;
pub const RPC_C_AUTHN_WINNT: u32 = 10;
pub const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;

// Action Types (`fwptypes.h`)
pub const FWP_ACTION_FLAG_TERMINATING: u32 = 0x0000_1000;
pub const FWP_ACTION_BLOCK: u32 = 0x0000_0001 | FWP_ACTION_FLAG_TERMINATING;
pub const FWP_ACTION_PERMIT: u32 = 0x0000_0002 | FWP_ACTION_FLAG_TERMINATING;

// FWP_DATA_TYPE Constants (`fwptypes.h`)
pub const FWP_EMPTY: u32 = 0;
pub const FWP_UINT8: u32 = 1;
pub const FWP_UINT16: u32 = 2;
pub const FWP_UINT32: u32 = 3;
pub const FWP_UINT64: u32 = 4;
pub const FWP_BYTE_BLOB_TYPE: u32 = 12;
pub const FWP_V4_ADDR_MASK: u32 = 0x100;
pub const FWP_V6_ADDR_MASK: u32 = 0x101;

// FWP_MATCH_TYPE Constants (`fwptypes.h`)
pub const FWP_MATCH_EQUAL: u32 = 0;
pub const FWP_MATCH_FLAGS_ALL_SET: u32 = 6;
pub const FWP_MATCH_FLAGS_ANY_SET: u32 = 7;
pub const FWP_MATCH_FLAGS_NONE_SET: u32 = 8;

// Condition Flags (`fwptypes.h`)
pub const FWP_CONDITION_FLAG_IS_LOOPBACK: u32 = 0x0000_0001;

// IP Protocol Numbers
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;

// WFP Built-in ALE Layer GUIDs (`fwpmu.h`)

/// `FWPM_LAYER_ALE_AUTH_CONNECT_V4` (`c38d57d1-05a7-4c33-904f-7fbceee60e82`).
pub const FWPM_LAYER_ALE_AUTH_CONNECT_V4: GUID = GUID::from_parts(
    0xc38d_57d1, 0x05a7, 0x4c33, [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
);

/// `FWPM_LAYER_ALE_AUTH_CONNECT_V6` (`4a72393b-319f-44bc-84c3-ba54dcb3b6b4`).
pub const FWPM_LAYER_ALE_AUTH_CONNECT_V6: GUID = GUID::from_parts(
    0x4a72_393b, 0x319f, 0x44bc, [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4],
);

/// `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` (`e1cd9fe7-f4b5-4273-96c0-592e487b8650`).
pub const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4: GUID = GUID::from_parts(
    0xe1cd_9fe7, 0xf4b5, 0x4273, [0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50],
);

/// `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6` (`a3b42c97-9f04-4672-b87e-cee9c483257f`).
pub const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6: GUID = GUID::from_parts(
    0xa3b4_2c97, 0x9f04, 0x4672, [0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f],
);

// WFP Built-in Condition Field GUIDs (`fwpmu.h`)

/// `FWPM_CONDITION_IP_REMOTE_ADDRESS` (`b235ae9a-1d64-49b8-a44c-5ff3d9095045`).
pub const FWPM_CONDITION_IP_REMOTE_ADDRESS: GUID = GUID::from_parts(
    0xb235_ae9a, 0x1d64, 0x49b8, [0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45],
);

/// `FWPM_CONDITION_IP_LOCAL_INTERFACE` (`4cd62a49-59c3-4969-b7f3-bda5d32890a4`).
pub const FWPM_CONDITION_IP_LOCAL_INTERFACE: GUID = GUID::from_parts(
    0x4cd6_2a49, 0x59c3, 0x4969, [0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4],
);

/// `FWPM_CONDITION_IP_PROTOCOL` (`3971ef2b-623e-4f9a-8cb1-6e79b806b9a7`).
pub const FWPM_CONDITION_IP_PROTOCOL: GUID = GUID::from_parts(
    0x3971_ef2b, 0x623e, 0x4f9a, [0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7],
);

/// `FWPM_CONDITION_IP_LOCAL_PORT` (`0c1ba1af-5765-453f-af22-a8f791ac775b`).
pub const FWPM_CONDITION_IP_LOCAL_PORT: GUID = GUID::from_parts(
    0x0c1b_a1af, 0x5765, 0x453f, [0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b],
);

/// `FWPM_CONDITION_ICMP_TYPE` (SDK alias for `FWPM_CONDITION_IP_LOCAL_PORT`, `fwpmu.h:1720`).
pub const FWPM_CONDITION_ICMP_TYPE: GUID = FWPM_CONDITION_IP_LOCAL_PORT;

/// `FWPM_CONDITION_IP_REMOTE_PORT` (`c35a604d-d22b-4e1a-91b4-68f674ee674b`).
pub const FWPM_CONDITION_IP_REMOTE_PORT: GUID = GUID::from_parts(
    0xc35a_604d, 0xd22b, 0x4e1a, [0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b],
);

/// `FWPM_CONDITION_FLAGS` (`632ce23b-5167-435c-86d7-e903684aa80c`).
pub const FWPM_CONDITION_FLAGS: GUID = GUID::from_parts(
    0x632c_e23b, 0x5167, 0x435c, [0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c],
);

/// `FWPM_CONDITION_ALE_APP_ID` (`d78e1e87-8644-4ea5-9437-d809ecefc971`).
pub const FWPM_CONDITION_ALE_APP_ID: GUID = GUID::from_parts(
    0xd78e_1e87, 0x8644, 0x4ea5, [0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71],
);

// Deterministic fallback/dry-run GUIDs & per-session dynamic sublayer GUID generator

/// Deterministic dry-run sublayer GUID for `new_hpw Strict Route` tests.
pub const NEW_HPW_SUBLAYER_GUID: GUID = GUID::from_parts(
    0x6e65_7768, 0x7077, 0x4b53, [0x9a, 0x01, 0x57, 0x46, 0x50, 0x53, 0x55, 0x42],
);

/// Legacy default WFP session GUID constant (live sessions pass `GUID::zeroed()` to BFE).
pub const NEW_HPW_SESSION_GUID: GUID = GUID::from_parts(
    0x6e65_7768, 0x7077, 0x4b53, [0x9a, 0x02, 0x57, 0x46, 0x50, 0x53, 0x45, 0x53],
);

static SUBLAYER_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a unique RFC 4122 v4 dynamic sublayer GUID per live session so overlapping
/// UAC restarts never collide with `FWP_E_ALREADY_EXISTS` on a dying process's sublayer.
pub fn generate_dynamic_sublayer_guid() -> GUID {
    let mut b = random_array::<16>().unwrap_or_else(|_| {
        let seq = SUBLAYER_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = u64::from(std::process::id());
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&(0x6e65_7768_7077_4b53u64 ^ seq.rotate_left(17)).to_le_bytes());
        out[8..16].copy_from_slice(&(pid.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seq).to_le_bytes());
        out
    });
    b[8] = (b[8] & 0x3F) | 0x80; // RFC 4122 variant
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = (u16::from_le_bytes([b[6], b[7]]) & 0x0FFF) | 0x4000; // RFC 4122 v4
    let d4 = [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]];
    GUID::from_parts(d1, d2, d3, d4)
}
