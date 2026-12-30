//! Zero-polling, zero-allocation Linux `AF_NETLINK` (`NETLINK_ROUTE`) multicast monitor.
//! Opens a non-blocking `SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC` socket for O(1) `EpollReactor`.

use crate::os::net::OsNetError;

pub const RTMGRP_LINK: u32 = 1;
pub const RTMGRP_IPV4_IFADDR: u32 = 0x10;
pub const RTMGRP_IPV4_ROUTE: u32 = 0x40;
pub const RTMGRP_IPV6_IFADDR: u32 = 0x100;
pub const RTMGRP_IPV6_ROUTE: u32 = 0x400;
pub const DEFAULT_RTM_GROUPS: u32 =
    RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE;

pub const LINUX_EVT_LINK: u32 = 1 << 0;
pub const LINUX_EVT_ADDR: u32 = 1 << 1;
pub const LINUX_EVT_ROUTE: u32 = 1 << 2;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;

/// Walks 4-byte-aligned `NlMsgHdr` records in `buf`, returning a `LINUX_EVT_*` bitmask.
/// Never panics on malformed/truncated input; suppresses link/addr events for `ignore_ifindex`.
pub fn classify_netlink_batch(buf: &[u8], ignore_ifindex: u32) -> u32 {
    let (mut mask, mut off) = (0u32, 0usize);
    while buf.len().saturating_sub(off) >= 16 {
        let len = u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        if len < 16 || len > buf.len() - off { break; }
        let ty = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        let skip_self = ignore_ifindex != 0
            && len >= 24
            && u32::from_ne_bytes([buf[off + 20], buf[off + 21], buf[off + 22], buf[off + 23]])
                == ignore_ifindex;
        match ty {
            RTM_NEWLINK | RTM_DELLINK if !skip_self => mask |= LINUX_EVT_LINK,
            RTM_NEWADDR | RTM_DELADDR if !skip_self => mask |= LINUX_EVT_ADDR,
            RTM_NEWROUTE | RTM_DELROUTE => mask |= LINUX_EVT_ROUTE,
            _ => {}
        }
        off = off.saturating_add(len.saturating_add(3) & !3);
    }
    mask
}

#[cfg(target_os = "linux")]
mod sys {
    use core::ffi::{c_int, c_void};
    pub const AF_NETLINK: c_int = 16;
    pub const NETLINK_ROUTE: c_int = 0;
    pub const SOCK_FLAGS: c_int = 3 | 0x800 | 0x80000; // SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC
    pub const SOL_SOCKET: c_int = 1;
    pub const SO_RCVBUF: c_int = 8;
    pub const MSG_TRUNC: c_int = 0x20;
    pub const ENOBUFS: c_int = 105;

    #[repr(C)]
    pub struct SockAddrNl { pub nl_family: u16, pub nl_pad: u16, pub nl_pid: u32, pub nl_groups: u32 }

    extern "C" {
        pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        pub fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
        pub fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
        pub fn setsockopt(fd: c_int, level: c_int, opt: c_int, val: *const c_void, len: u32) -> c_int;
        pub fn close(fd: c_int) -> c_int;
    }
}

/// Non-blocking Linux `AF_NETLINK` multicast watcher for kernel link/address/route events.
#[derive(Debug)]
pub struct LinuxNetlinkMonitor { fd: i32, ignore_ifindex: u32 }

impl LinuxNetlinkMonitor {
    /// Opens and binds a non-blocking `NETLINK_ROUTE` socket subscribed to [`DEFAULT_RTM_GROUPS`].
    #[inline] pub fn open() -> Result<Self, OsNetError> { Self::open_with_groups(DEFAULT_RTM_GROUPS) }

    /// Opens and binds a non-blocking `NETLINK_ROUTE` socket subscribed to custom `groups`.
    #[cfg(target_os = "linux")]
    pub fn open_with_groups(groups: u32) -> Result<Self, OsNetError> {
        use core::{ffi::c_int, mem::size_of};
        use std::io;
        // SAFETY: Valid `AF_NETLINK` socket creation flags.
        let fd = unsafe { sys::socket(sys::AF_NETLINK, sys::SOCK_FLAGS, sys::NETLINK_ROUTE) };
        if fd < 0 { return Err(map_err("netlink socket", io::Error::last_os_error())); }
        let rcvbuf: c_int = 131_072;
        // SAFETY: Best-effort `SO_RCVBUF` hint on owned fd to minimize multicast `ENOBUFS`.
        unsafe { sys::setsockopt(fd, sys::SOL_SOCKET, sys::SO_RCVBUF, (&rcvbuf as *const c_int).cast(), size_of::<c_int>() as u32); }
        let addr = sys::SockAddrNl { nl_family: sys::AF_NETLINK as u16, nl_pad: 0, nl_pid: 0, nl_groups: groups };
        // SAFETY: `addr` is a properly initialized `sockaddr_nl` with matching byte size.
        if unsafe { sys::bind(fd, (&addr as *const sys::SockAddrNl).cast(), size_of::<sys::SockAddrNl>() as u32) } < 0 {
            let err = io::Error::last_os_error();
            unsafe { sys::close(fd) };
            return Err(map_err("netlink bind", err));
        }
        Ok(Self { fd, ignore_ifindex: 0 })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn open_with_groups(_groups: u32) -> Result<Self, OsNetError> { Err(OsNetError::UnsupportedPlatform) }

    /// Returns the raw fd for `EpollReactor` registration (`READABLE | EDGE_TRIGGERED`).
    #[inline] pub const fn raw_fd(&self) -> i32 { self.fd }
    #[inline] pub fn set_ignore_ifindex(&mut self, ifindex: u32) { self.ignore_ifindex = ifindex; }
    #[inline] pub const fn ignore_ifindex(&self) -> u32 { self.ignore_ifindex }

    /// Drains all queued netlink datagrams into a stack buffer until `EAGAIN`/`EWOULDBLOCK`.
    #[cfg(target_os = "linux")]
    pub fn drain_events(&self) -> u32 {
        use std::io::{self, ErrorKind};
        let (mut mask, mut overflow_hits, mut buf) = (0u32, 0u8, [0u8; 16_384]);
        loop {
            // SAFETY: `self.fd` is an owned non-blocking netlink socket; `buf` is valid stack storage.
            let n = unsafe { sys::recv(self.fd, buf.as_mut_ptr().cast(), buf.len(), sys::MSG_TRUNC) };
            if n > 0 {
                let n_usize = n as usize;
                if n_usize > buf.len() { mask |= LINUX_EVT_LINK | LINUX_EVT_ADDR | LINUX_EVT_ROUTE; }
                mask |= classify_netlink_batch(&buf[..n_usize.min(buf.len())], self.ignore_ifindex);
                continue;
            }
            if n == 0 { break; }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted { continue; }
            if err.raw_os_error() == Some(sys::ENOBUFS) {
                mask |= LINUX_EVT_LINK | LINUX_EVT_ADDR | LINUX_EVT_ROUTE;
                overflow_hits = overflow_hits.saturating_add(1);
                if overflow_hits < 2 { continue; }
            }
            break;
        }
        mask
    }

    #[cfg(not(target_os = "linux"))]
    #[inline] pub fn drain_events(&self) -> u32 { 0 }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxNetlinkMonitor {
    fn drop(&mut self) { if self.fd >= 0 { unsafe { sys::close(self.fd) }; self.fd = -1; } }
}

#[cfg(target_os = "linux")]
#[inline]
fn map_err(op: &'static str, err: std::io::Error) -> OsNetError {
    if err.kind() == std::io::ErrorKind::PermissionDenied { OsNetError::AccessDenied(op) } else { OsNetError::io(op, err) }
}
