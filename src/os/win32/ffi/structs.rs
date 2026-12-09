//! ABI-exact Win32 core structures (`OVERLAPPED`, `OVERLAPPED_ENTRY`, `SECURITY_ATTRIBUTES`, `GUID`).

#![allow(non_camel_case_types, non_snake_case)]

use core::ptr;

use super::types::{BOOL, DWORD, FALSE, HANDLE, LPVOID, TRUE, ULONG_PTR};

/// Win32 `OVERLAPPED` structure for asynchronous / IOCP I/O operations.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OVERLAPPED {
    pub Internal: ULONG_PTR,
    pub InternalHigh: ULONG_PTR,
    pub Offset: DWORD,
    pub OffsetHigh: DWORD,
    pub hEvent: HANDLE,
}

impl OVERLAPPED {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            Internal: 0,
            InternalHigh: 0,
            Offset: 0,
            OffsetHigh: 0,
            hEvent: ptr::null_mut(),
        }
    }
}

impl Default for OVERLAPPED {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

/// Win32 `OVERLAPPED_ENTRY` structure for batched `GetQueuedCompletionStatusEx` polling.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OVERLAPPED_ENTRY {
    pub lpCompletionKey: ULONG_PTR,
    pub lpOverlapped: *mut OVERLAPPED,
    pub Internal: ULONG_PTR,
    pub dwNumberOfBytesTransferred: DWORD,
}

impl OVERLAPPED_ENTRY {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            lpCompletionKey: 0,
            lpOverlapped: ptr::null_mut(),
            Internal: 0,
            dwNumberOfBytesTransferred: 0,
        }
    }
}

impl Default for OVERLAPPED_ENTRY {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

/// Win32 `SECURITY_ATTRIBUTES` structure for ACL-hardened kernel objects.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SECURITY_ATTRIBUTES {
    pub nLength: DWORD,
    pub lpSecurityDescriptor: LPVOID,
    pub bInheritHandle: BOOL,
}

impl SECURITY_ATTRIBUTES {
    #[inline]
    pub const fn new(security_descriptor: LPVOID, inherit_handle: bool) -> Self {
        Self {
            nLength: core::mem::size_of::<Self>() as DWORD,
            lpSecurityDescriptor: security_descriptor,
            bInheritHandle: if inherit_handle { TRUE } else { FALSE },
        }
    }

    #[inline]
    pub const fn zeroed() -> Self {
        Self::new(ptr::null_mut(), false)
    }
}

impl Default for SECURITY_ATTRIBUTES {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

/// Win32 `GUID` (128-bit globally unique identifier).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct GUID {
    pub Data1: u32,
    pub Data2: u16,
    pub Data3: u16,
    pub Data4: [u8; 8],
}

impl GUID {
    #[inline]
    pub const fn zeroed() -> Self {
        Self { Data1: 0, Data2: 0, Data3: 0, Data4: [0; 8] }
    }

    #[inline]
    pub const fn from_parts(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        Self { Data1: d1, Data2: d2, Data3: d3, Data4: d4 }
    }
}
