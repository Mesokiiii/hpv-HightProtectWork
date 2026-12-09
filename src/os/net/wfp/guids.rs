//! Windows Filtering Platform constants, layer GUIDs, and condition field GUIDs.

#![allow(non_upper_case_globals)]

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

// WFP Built-in ALE Layer GUIDs (`fwpmu.h`)

/// `FWPM_LAYER_ALE_AUTH_CONNECT_V4` (`c38d57d1-05a7-4c33-904f-7fbceee60e82`).
pub const FWPM_LAYER_ALE_AUTH_CONNECT_V4: GUID = GUID::from_parts(
    0xc38d_57d1,
    0x05a7,
    0x4c33,
    [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
);

/// `FWPM_LAYER_ALE_AUTH_CONNECT_V6` (`4a72393b-319f-44bc-84c3-ba54dcb3b6b4`).
pub const FWPM_LAYER_ALE_AUTH_CONNECT_V6: GUID = GUID::from_parts(
    0x4a72_393b,
    0x319f,
    0x44bc,
    [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4],
);

// WFP Built-in Condition Field GUIDs (`fwpmu.h`)

/// `FWPM_CONDITION_IP_REMOTE_ADDRESS` (`b235ae9a-1d64-49b8-a44c-5ff3d9095045`).
pub const FWPM_CONDITION_IP_REMOTE_ADDRESS: GUID = GUID::from_parts(
    0xb235_ae9a,
    0x1d64,
    0x49b8,
    [0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45],
);

/// `FWPM_CONDITION_IP_LOCAL_INTERFACE` (`4cd62a49-59c3-4969-b7f3-bda5d32890a4`).
pub const FWPM_CONDITION_IP_LOCAL_INTERFACE: GUID = GUID::from_parts(
    0x4cd6_2a49,
    0x59c3,
    0x4969,
    [0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4],
);

/// `FWPM_CONDITION_IP_PROTOCOL` (`3971ef2b-623e-4f9a-8cb1-6e79b806b9a7`).
pub const FWPM_CONDITION_IP_PROTOCOL: GUID = GUID::from_parts(
    0x3971_ef2b,
    0x623e,
    0x4f9a,
    [0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7],
);

/// `FWPM_CONDITION_IP_REMOTE_PORT` (`c35a604d-d22b-4e1a-91b4-68f674ee674b`).
pub const FWPM_CONDITION_IP_REMOTE_PORT: GUID = GUID::from_parts(
    0xc35a_604d,
    0xd22b,
    0x4e1a,
    [0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b],
);

/// `FWPM_CONDITION_FLAGS` (`632ce23b-5167-435c-86d7-e903684aa80c`).
pub const FWPM_CONDITION_FLAGS: GUID = GUID::from_parts(
    0x632c_e23b,
    0x5167,
    0x435c,
    [0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c],
);

// Deterministic `new_hpw` Sublayer & Session GUIDs

/// Dedicated dynamic sublayer GUID for `new_hpw Strict Route` kill switch filters.
pub const NEW_HPW_SUBLAYER_GUID: GUID = GUID::from_parts(
    0x6e65_7768,
    0x7077,
    0x4b53,
    [0x9a, 0x01, 0x57, 0x46, 0x50, 0x53, 0x55, 0x42],
);

/// Default WFP dynamic session key for `new_hpw Strict Route`.
pub const NEW_HPW_SESSION_GUID: GUID = GUID::from_parts(
    0x6e65_7768,
    0x7077,
    0x4b53,
    [0x9a, 0x02, 0x57, 0x46, 0x50, 0x53, 0x45, 0x53],
);
