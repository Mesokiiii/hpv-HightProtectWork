//! Raw Linux `AF_NETLINK` / `NETLINK_ROUTE` datagram socket executor (musl-compatible).

use std::io;

#[cfg(target_os = "linux")]
use {
    super::abi::{
        SockAddrNl, AF_NETLINK, EADDRINUSE, EINVAL, ENOENT, ESRCH, NETLINK_ROUTE, NLMSG_ERROR,
        SOCK_CLOEXEC, SOCK_RAW, SOL_SOCKET, SO_RCVBUF,
    },
    super::netlink::nlmsg_align,
    core::ffi::{c_int, c_long, c_void},
    core::mem::size_of,
    std::io::ErrorKind,
};

#[cfg(target_os = "linux")]
const SO_RCVTIMEO: c_int = 20;
#[cfg(target_os = "linux")]
const MAX_SKIP_MSGS: usize = 64;

#[cfg(target_os = "linux")]
#[repr(C)]
struct TimeVal { tv_sec: c_long, tv_usec: c_long }

#[cfg(target_os = "linux")]
extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn sendto(fd: c_int, buf: *const c_void, len: usize, flags: c_int, addr: *const c_void, addrlen: u32) -> isize;
    fn recvfrom(fd: c_int, buf: *mut c_void, len: usize, flags: c_int, addr: *mut c_void, addrlen: *mut u32) -> isize;
    fn setsockopt(fd: c_int, level: c_int, opt: c_int, val: *const c_void, len: u32) -> c_int;
    fn getpid() -> c_int;
    fn close(fd: c_int) -> c_int;
}

#[cfg(target_os = "linux")]
struct FdGuard(c_int);
#[cfg(target_os = "linux")]
impl Drop for FdGuard {
    fn drop(&mut self) { unsafe { close(self.0) }; }
}

#[cfg(target_os = "linux")]
fn open_netlink_socket() -> Result<FdGuard, io::Error> {
    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    let guard = FdGuard(fd);
    let rcvbuf: c_int = 65_536;
    let tv = TimeVal { tv_sec: 2, tv_usec: 0 };
    unsafe {
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (&rcvbuf as *const c_int).cast(), size_of::<c_int>() as u32);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (&tv as *const TimeVal).cast(), size_of::<TimeVal>() as u32);
    }
    let nl_sz = size_of::<SockAddrNl>() as u32;
    let mut local = SockAddrNl {
        nl_family: AF_NETLINK as u16, nl_pad: 0, nl_pid: unsafe { getpid() } as u32, nl_groups: 0,
    };
    if unsafe { bind(fd, (&local as *const SockAddrNl).cast(), nl_sz) } < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(EADDRINUSE) { return Err(err); }
        local.nl_pid = 0;
        if unsafe { bind(fd, (&local as *const SockAddrNl).cast(), nl_sz) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(guard)
}

#[cfg(target_os = "linux")]
fn scan_ack_for_seq(resp: &[u8], expected_seq: u32) -> Option<Result<(), i32>> {
    let mut off = 0usize;
    while resp.len().saturating_sub(off) >= 16 {
        let len = usize::try_from(u32::from_ne_bytes(resp[off..off + 4].try_into().unwrap())).ok()?;
        let ty = u16::from_ne_bytes(resp[off + 4..off + 6].try_into().unwrap());
        let seq = u32::from_ne_bytes(resp[off + 8..off + 12].try_into().unwrap());
        if len < 16 || off.saturating_add(len) > resp.len() { return Some(Err(EINVAL)); }
        if ty == NLMSG_ERROR && seq == expected_seq {
            if len < 20 { return Some(Err(EINVAL)); }
            let code = i32::from_ne_bytes(resp[off + 16..off + 20].try_into().unwrap());
            return Some(if code == 0 { Ok(()) } else { Err(if code < 0 { code.saturating_neg() } else { code }) });
        }
        off = off.saturating_add(nlmsg_align(len));
    }
    None
}

#[cfg(target_os = "linux")]
fn send_and_wait_ack(fd: c_int, msg: &[u8], rx: &mut [u8; 4096]) -> Result<(), io::Error> {
    if msg.len() < 16 { return Err(io::Error::new(ErrorKind::InvalidInput, "short netlink message")); }
    let kern = SockAddrNl { nl_family: AF_NETLINK as u16, nl_pad: 0, nl_pid: 0, nl_groups: 0 };
    let nl_sz = size_of::<SockAddrNl>() as u32;
    let seq = u32::from_ne_bytes(msg[8..12].try_into().unwrap());
    while unsafe { sendto(fd, msg.as_ptr().cast(), msg.len(), 0, (&kern as *const SockAddrNl).cast(), nl_sz) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted { return Err(e); }
    }
    for _ in 0..MAX_SKIP_MSGS {
        let r = unsafe { recvfrom(fd, rx.as_mut_ptr().cast(), rx.len(), 0, core::ptr::null_mut(), core::ptr::null_mut()) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted { continue; }
            return Err(e);
        }
        if let Some(res) = scan_ack_for_seq(&rx[..r as usize], seq) {
            return res.map_err(io::Error::from_raw_os_error);
        }
    }
    Err(io::Error::new(ErrorKind::TimedOut, "netlink ACK seq mismatch limit"))
}

/// Execute serialized `rtnetlink` messages over `AF_NETLINK`/`NETLINK_ROUTE` and verify each ACK.
#[cfg(target_os = "linux")]
pub fn apply_netlink_messages(msgs: &[Vec<u8>]) -> Result<(), io::Error> {
    let guard = open_netlink_socket()?;
    let mut rx = [0u8; 4096];
    for msg in msgs { send_and_wait_ack(guard.0, msg, &mut rx)?; }
    Ok(())
}

/// Best-effort rollback executing ALL messages, ignoring `ESRCH`/`ENOENT` and continuing on errors.
#[cfg(target_os = "linux")]
pub fn apply_netlink_best_effort(msgs: &[Vec<u8>]) {
    let Ok(guard) = open_netlink_socket() else { return };
    let mut rx = [0u8; 4096];
    for msg in msgs {
        if let Err(err) = send_and_wait_ack(guard.0, msg, &mut rx) {
            let _ignored = matches!(err.raw_os_error(), Some(ESRCH) | Some(ENOENT));
        }
    }
}

/// Non-Linux stub for `apply_netlink_messages`.
#[cfg(not(target_os = "linux"))]
pub fn apply_netlink_messages(msgs: &[Vec<u8>]) -> Result<(), io::Error> {
    let _ = msgs;
    Err(io::Error::new(io::ErrorKind::Unsupported, "rtnetlink is only supported on Linux"))
}

/// Non-Linux no-op stub for `apply_netlink_best_effort`.
#[cfg(not(target_os = "linux"))]
pub fn apply_netlink_best_effort(_msgs: &[Vec<u8>]) {}
