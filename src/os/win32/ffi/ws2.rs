//! Minimal raw `ws2_32.dll` Winsock2 FFI bindings for overlapped IOCP socket I/O.

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

use core::ffi::c_void;
use core::ptr;

use super::types::{BOOL, DWORD, OVERLAPPED, ULONG, WORD};

pub type SOCKET = usize;

pub const INVALID_SOCKET: SOCKET = !0usize;
pub const SOCKET_ERROR: i32 = -1;

pub const WSADESCRIPTION_LEN: usize = 256;
pub const WSASYS_STATUS_LEN: usize = 128;
pub const WSA_FLAG_OVERLAPPED: DWORD = 0x01;
pub const WSA_IO_PENDING: i32 = 997;
pub const WSAEWOULDBLOCK: i32 = 10035;
pub const WSAECONNRESET: i32 = 10054;
pub const WSA_VERSION_2_2: WORD = 0x0202;

/// Packs major/minor Winsock version bytes (`MAKEWORD(major, minor)`).
#[inline]
pub const fn wsa_make_version(major: u8, minor: u8) -> WORD {
    (major as WORD) | ((minor as WORD) << 8)
}

/// Winsock scatter/gather buffer descriptor (`WSABUF`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct WSABUF {
    pub len: ULONG,
    pub buf: *mut u8,
}

impl WSABUF {
    #[inline]
    pub const fn new(buf: *mut u8, len: ULONG) -> Self {
        Self { len, buf }
    }

    #[inline]
    pub fn from_mut_slice(slice: &mut [u8]) -> Self {
        Self {
            len: slice.len().min(u32::MAX as usize) as ULONG,
            buf: slice.as_mut_ptr(),
        }
    }

    #[inline]
    pub fn from_slice(slice: &[u8]) -> Self {
        Self {
            len: slice.len().min(u32::MAX as usize) as ULONG,
            buf: slice.as_ptr() as *mut u8,
        }
    }
}

/// Winsock2 `WSADATA` struct (ABI-exact for 64-bit Windows).
#[cfg(target_pointer_width = "64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WSADATA {
    pub wVersion: WORD,
    pub wHighVersion: WORD,
    pub iMaxSockets: u16,
    pub iMaxUdpDg: u16,
    pub lpVendorInfo: *mut u8,
    pub szDescription: [u8; WSADESCRIPTION_LEN + 1],
    pub szSystemStatus: [u8; WSASYS_STATUS_LEN + 1],
}

/// Winsock2 `WSADATA` struct (ABI-exact for 32-bit Windows).
#[cfg(not(target_pointer_width = "64"))]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WSADATA {
    pub wVersion: WORD,
    pub wHighVersion: WORD,
    pub szDescription: [u8; WSADESCRIPTION_LEN + 1],
    pub szSystemStatus: [u8; WSASYS_STATUS_LEN + 1],
    pub iMaxSockets: u16,
    pub iMaxUdpDg: u16,
    pub lpVendorInfo: *mut u8,
}

impl WSADATA {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            wVersion: 0,
            wHighVersion: 0,
            iMaxSockets: 0,
            iMaxUdpDg: 0,
            lpVendorInfo: ptr::null_mut(),
            szDescription: [0u8; WSADESCRIPTION_LEN + 1],
            szSystemStatus: [0u8; WSASYS_STATUS_LEN + 1],
        }
    }
}

impl Default for WSADATA {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

#[cfg_attr(windows, link(name = "ws2_32"))]
extern "system" {
    pub fn WSAStartup(wVersionRequested: WORD, lpWSAData: *mut WSADATA) -> i32;
    pub fn WSACleanup() -> i32;
    pub fn WSARecv(
        s: SOCKET,
        lpBuffers: *mut WSABUF,
        dwBufferCount: DWORD,
        lpNumberOfBytesRecvd: *mut DWORD,
        lpFlags: *mut DWORD,
        lpOverlapped: *mut OVERLAPPED,
        lpCompletionRoutine: *const c_void,
    ) -> i32;
    pub fn WSASend(
        s: SOCKET,
        lpBuffers: *const WSABUF,
        dwBufferCount: DWORD,
        lpNumberOfBytesSent: *mut DWORD,
        dwFlags: DWORD,
        lpOverlapped: *mut OVERLAPPED,
        lpCompletionRoutine: *const c_void,
    ) -> i32;
    pub fn WSAGetOverlappedResult(
        s: SOCKET,
        lpOverlapped: *const OVERLAPPED,
        lpcbTransfer: *mut DWORD,
        fWait: BOOL,
        lpdwFlags: *mut DWORD,
    ) -> BOOL;
    pub fn WSAGetLastError() -> i32;
    pub fn closesocket(s: SOCKET) -> i32;
}
