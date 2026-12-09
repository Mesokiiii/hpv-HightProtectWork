//! Official Wintun C-ABI opaque handles, GUID layout, and all 11 function signatures.

use core::ffi::c_void;

/// Minimum Wintun ring capacity (128 KiB).
pub const WINTUN_MIN_RING_CAPACITY: u32 = 0x20000;
/// Maximum Wintun ring capacity (64 MiB).
pub const WINTUN_MAX_RING_CAPACITY: u32 = 0x400_0000;
/// Maximum single IP packet size accepted by Wintun (65535 bytes).
pub const WINTUN_MAX_IP_PACKET_SIZE: usize = 0xFFFF;
/// Win32 `ERROR_NO_MORE_ITEMS` returned when the receive ring is empty.
pub const ERROR_NO_MORE_ITEMS: u32 = 259;
/// Win32 `ERROR_BUFFER_OVERFLOW` returned when the send ring is full.
pub const ERROR_BUFFER_OVERFLOW: u32 = 111;

/// Opaque handle returned by `WintunCreateAdapter` / `WintunOpenAdapter`.
pub type WintunAdapterHandle = *mut c_void;
/// Opaque handle returned by `WintunStartSession`.
pub type WintunSessionHandle = *mut c_void;
/// Win32 `HANDLE` returned by `WintunGetReadWaitEvent`.
pub type WinHandle = *mut c_void;

/// Windows `GUID` ABI structure (16 bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

pub type WintunCreateAdapterFn = unsafe extern "system" fn(
    name: *const u16,
    tunnel_type: *const u16,
    requested_guid: *const Guid,
) -> WintunAdapterHandle;

pub type WintunOpenAdapterFn =
    unsafe extern "system" fn(name: *const u16) -> WintunAdapterHandle;

pub type WintunCloseAdapterFn =
    unsafe extern "system" fn(adapter: WintunAdapterHandle);

pub type WintunStartSessionFn = unsafe extern "system" fn(
    adapter: WintunAdapterHandle,
    capacity: u32,
) -> WintunSessionHandle;

pub type WintunEndSessionFn =
    unsafe extern "system" fn(session: WintunSessionHandle);

pub type WintunGetReadWaitEventFn =
    unsafe extern "system" fn(session: WintunSessionHandle) -> WinHandle;

pub type WintunReceivePacketFn = unsafe extern "system" fn(
    session: WintunSessionHandle,
    packet_size: *mut u32,
) -> *mut u8;

pub type WintunReleaseReceivePacketFn =
    unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);

pub type WintunAllocateSendPacketFn = unsafe extern "system" fn(
    session: WintunSessionHandle,
    packet_size: u32,
) -> *mut u8;

pub type WintunSendPacketFn =
    unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);

pub type WintunGetAdapterLuidFn =
    unsafe extern "system" fn(adapter: WintunAdapterHandle, luid: *mut u64);

/// All 11 resolved official Wintun C-ABI entry points.
#[derive(Copy, Clone)]
pub struct WintunApi {
    pub create_adapter: WintunCreateAdapterFn,
    pub open_adapter: WintunOpenAdapterFn,
    pub close_adapter: WintunCloseAdapterFn,
    pub start_session: WintunStartSessionFn,
    pub end_session: WintunEndSessionFn,
    pub get_read_wait_event: WintunGetReadWaitEventFn,
    pub receive_packet: WintunReceivePacketFn,
    pub release_receive_packet: WintunReleaseReceivePacketFn,
    pub allocate_send_packet: WintunAllocateSendPacketFn,
    pub send_packet: WintunSendPacketFn,
    pub get_adapter_luid: WintunGetAdapterLuidFn,
}
