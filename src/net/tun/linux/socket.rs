//! Raw Linux `AF_NETLINK` / `NETLINK_ROUTE` datagram socket executor (musl-compatible).

use std::io;

#[cfg(target_os = "linux")]
use {
    super::abi::{
        SockAddrNl, AF_NETLINK, EADDRINUSE, NETLINK_ROUTE, SOCK_CLOEXEC, SOCK_RAW, SOL_SOCKET,
        SO_RCVBUF,
    },
    super::netlink::parse_nlmsg_ack,
    core::ffi::{c_int, c_void},
    core::mem::size_of,
    std::io::ErrorKind,
};

#[cfg(target_os = "linux")]
extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn sendto(
        fd: c_int, buf: *const c_void, len: usize, flags: c_int, addr: *const c_void, addrlen: u32,
    ) -> isize;
    fn recvfrom(
        fd: c_int, buf: *mut c_void, len: usize, flags: c_int, addr: *mut c_void, addrlen: *mut u32,
    ) -> isize;
    fn setsockopt(fd: c_int, level: c_int, opt: c_int, val: *const c_void, len: u32) -> c_int;
    fn getpid() -> c_int;
    fn close(fd: c_int) -> c_int;
}

/// Execute serialized `rtnetlink` messages over `AF_NETLINK`/`NETLINK_ROUTE` and verify each ACK.
#[cfg(target_os = "linux")]
pub fn apply_netlink_messages(msgs: &[Vec<u8>]) -> Result<(), io::Error> {
    struct FdGuard(c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe { close(self.0) };
        }
    }

    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let _fd_guard = FdGuard(fd);

    let rcvbuf: c_int = 65_536;
    let opt_len = size_of::<c_int>() as u32;
    unsafe { setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (&rcvbuf as *const c_int).cast(), opt_len) };

    let nl_sz = size_of::<SockAddrNl>() as u32;
    let mut local = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: unsafe { getpid() } as u32,
        nl_groups: 0,
    };
    if unsafe { bind(fd, (&local as *const SockAddrNl).cast(), nl_sz) } < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(EADDRINUSE) {
            return Err(err);
        }
        local.nl_pid = 0;
        if unsafe { bind(fd, (&local as *const SockAddrNl).cast(), nl_sz) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let kern = SockAddrNl { nl_family: AF_NETLINK as u16, nl_pad: 0, nl_pid: 0, nl_groups: 0 };
    let mut rx = [0u8; 4096];
    for msg in msgs {
        if msg.len() < 16 {
            return Err(io::Error::new(ErrorKind::InvalidInput, "short netlink message"));
        }
        let seq = u32::from_ne_bytes(msg[8..12].try_into().unwrap());
        while unsafe {
            sendto(fd, msg.as_ptr().cast(), msg.len(), 0, (&kern as *const SockAddrNl).cast(), nl_sz)
        } < 0
        {
            let e = io::Error::last_os_error();
            if e.kind() != ErrorKind::Interrupted {
                return Err(e);
            }
        }
        let n = loop {
            let r = unsafe {
                recvfrom(
                    fd,
                    rx.as_mut_ptr().cast(),
                    rx.len(),
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                )
            };
            if r >= 0 {
                break r as usize;
            }
            let e = io::Error::last_os_error();
            if e.kind() != ErrorKind::Interrupted {
                return Err(e);
            }
        };
        parse_nlmsg_ack(&rx[..n], seq).map_err(io::Error::from_raw_os_error)?;
    }
    Ok(())
}

/// Non-Linux stub for `apply_netlink_messages`.
#[cfg(not(target_os = "linux"))]
pub fn apply_netlink_messages(msgs: &[Vec<u8>]) -> Result<(), io::Error> {
    let _ = msgs;
    Err(io::Error::new(io::ErrorKind::Unsupported, "rtnetlink is only supported on Linux"))
}
