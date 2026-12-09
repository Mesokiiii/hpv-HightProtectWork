//! Live Windows IPv4 uplink route resolver via dynamic `iphlpapi.dll!GetBestRoute2`.
//! Uses `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` and exact `netioapi.h` ABI layouts.

use crate::os::net::OsNetError;
#[cfg(windows)]
use core::{mem, ptr};
#[cfg(windows)]
use crate::os::win32::ffi::{
    constants::{ERROR_SUCCESS, LOAD_LIBRARY_SEARCH_SYSTEM32},
    kernel32::{FreeLibrary, GetProcAddress, LoadLibraryExW},
    types::{to_wide_null, HMODULE},
};

/// Win32 `AF_INET` address family (`ws2def.h`).
pub const AF_INET: u16 = 2;

/// Portable IPv4 uplink route snapshot resolved from the OS routing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinUplinkRoute {
    pub interface_luid: u64,
    pub interface_index: u32,
    pub next_hop_v4: [u8; 4],
    pub metric: u32,
}

/// Win32 `SOCKADDR_INET` (`ws2ipdef.h`): 28 bytes, 4-byte aligned.
#[repr(C, align(4))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockAddrInet {
    pub raw: [u8; 28],
}
impl Default for SockAddrInet {
    #[inline] fn default() -> Self { Self { raw: [0u8; 28] } }
}

/// Win32 `IP_ADDRESS_PREFIX` (`netioapi.h`): 32 bytes, 4-byte aligned.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IpAddressPrefix {
    pub prefix: SockAddrInet,
    pub prefix_length: u8,
}

/// Win32 `MIB_IPFORWARD_ROW2` (`netioapi.h`): exact 104 bytes, 8-byte aligned on x64.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MibIpForwardRow2 {
    pub interface_luid: u64,
    pub interface_index: u32,
    pub destination_prefix: IpAddressPrefix,
    pub next_hop: SockAddrInet,
    pub site_prefix_length: u8,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    pub metric: u32,
    pub protocol: u32,
    pub loopback: u8,
    pub autoconfigure_address: u8,
    pub publish: u8,
    pub immortal: u8,
    pub age: u32,
    pub origin: u32,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<SockAddrInet>() == 28 && align_of::<SockAddrInet>() == 4);
    assert!(size_of::<IpAddressPrefix>() == 32 && align_of::<IpAddressPrefix>() == 4);
    assert!(size_of::<MibIpForwardRow2>() == 104 && align_of::<MibIpForwardRow2>() == 8);
    assert!(offset_of!(MibIpForwardRow2, destination_prefix) == 12 && offset_of!(MibIpForwardRow2, next_hop) == 44);
    assert!(offset_of!(MibIpForwardRow2, valid_lifetime) == 76 && offset_of!(MibIpForwardRow2, metric) == 84 && offset_of!(MibIpForwardRow2, age) == 96);
};

impl WinUplinkRoute {
    /// Extracts a portable [`WinUplinkRoute`] from a populated [`MibIpForwardRow2`].
    #[inline]
    pub const fn from_row(row: &MibIpForwardRow2) -> Self {
        let next_hop_v4 = match decode_sockaddr_inet_v4(&row.next_hop) {
            Some(ip) => ip,
            None => [0; 4],
        };
        Self { interface_luid: row.interface_luid, interface_index: row.interface_index, next_hop_v4, metric: row.metric }
    }
}

/// Encodes an IPv4 address into a Win32 `SOCKADDR_INET` (`AF_INET`, port 0).
#[inline]
pub const fn encode_sockaddr_inet_v4(ip: [u8; 4]) -> SockAddrInet {
    let f = AF_INET.to_ne_bytes();
    let mut raw = [0u8; 28];
    raw[0] = f[0]; raw[1] = f[1];
    raw[4] = ip[0]; raw[5] = ip[1]; raw[6] = ip[2]; raw[7] = ip[3];
    SockAddrInet { raw }
}

/// Decodes an IPv4 address from a Win32 `SOCKADDR_INET`, returning `None` if not `AF_INET`.
#[inline]
pub const fn decode_sockaddr_inet_v4(sa: &SockAddrInet) -> Option<[u8; 4]> {
    if u16::from_ne_bytes([sa.raw[0], sa.raw[1]]) != AF_INET { return None; }
    Some([sa.raw[4], sa.raw[5], sa.raw[6], sa.raw[7]])
}

#[cfg(windows)]
type GetBestRoute2Fn = unsafe extern "system" fn(
    *const u64, u32, *const SockAddrInet, *const SockAddrInet, u32, *mut MibIpForwardRow2, *mut SockAddrInet,
) -> u32;

#[cfg(windows)]
struct DllGuard(HMODULE);
#[cfg(windows)]
impl Drop for DllGuard {
    fn drop(&mut self) {
        if !self.0.is_null() { unsafe { let _ = FreeLibrary(self.0); } }
    }
}

/// Queries the OS best IPv4 route to `dest_ip` via dynamic `iphlpapi.dll!GetBestRoute2`.
#[cfg(windows)]
pub fn query_best_uplink_v4(dest_ip: [u8; 4]) -> Result<WinUplinkRoute, OsNetError> {
    let dll = to_wide_null("iphlpapi.dll");
    // SAFETY: NUL-terminated UTF-16 name; `LOAD_LIBRARY_SEARCH_SYSTEM32` prevents DLL planting.
    let module = unsafe { LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() { return Err(OsNetError::LibraryUnavailable("iphlpapi.dll")); }
    let _guard = DllGuard(module);
    let raw = unsafe { GetProcAddress(module, b"GetBestRoute2\0".as_ptr()) };
    if raw.is_null() { return Err(OsNetError::LibraryUnavailable("iphlpapi.dll!GetBestRoute2")); }
    let get_best: GetBestRoute2Fn = unsafe { mem::transmute_copy(&raw) };
    let dest = encode_sockaddr_inet_v4(dest_ip);
    let (mut best_route, mut best_src) = (MibIpForwardRow2::default(), SockAddrInet::default());
    let rc = unsafe { get_best(ptr::null(), 0, ptr::null(), &dest, 0, &mut best_route, &mut best_src) };
    if rc != ERROR_SUCCESS { return Err(OsNetError::from_win32("GetBestRoute2", rc)); }
    Ok(WinUplinkRoute::from_row(&best_route))
}

/// Non-Windows stub returning `OsNetError::UnsupportedPlatform`.
#[cfg(not(windows))]
pub fn query_best_uplink_v4(_dest_ip: [u8; 4]) -> Result<WinUplinkRoute, OsNetError> {
    Err(OsNetError::UnsupportedPlatform)
}
