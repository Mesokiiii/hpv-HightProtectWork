//! Native Linux `/dev/net/tun` driver using raw musl-compatible syscalls.

use super::abi::validate_ifname;
use crate::net::tun::TunError;

#[cfg(target_os = "linux")]
use super::abi::{
    IfReqFlags, IFF_MULTI_QUEUE, IFF_NO_PI, IFF_TUN, IFNAMSIZ, O_CLOEXEC, O_NONBLOCK, O_RDWR,
    TUNSETIFF,
};
#[cfg(target_os = "linux")]
use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
#[cfg(target_os = "linux")]
use std::io::ErrorKind;

#[cfg(target_os = "linux")]
extern "C" {
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
    fn if_nametoindex(ifname: *const c_char) -> c_uint;
}

/// Configuration for opening a Linux Layer-3 TUN interface via `/dev/net/tun`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxTunConfig {
    pub name: String,
    pub mtu: u32,
    pub multi_queue: bool,
    pub nonblocking: bool,
}

impl Default for LinuxTunConfig {
    fn default() -> Self {
        Self { name: String::from("hpw0"), mtu: 1420, multi_queue: false, nonblocking: true }
    }
}

/// Owned handle to a Linux `/dev/net/tun` file descriptor (closed on `Drop`).
#[derive(Debug)]
pub struct LinuxTun {
    fd: i32,
    ifname: String,
    mtu: u32,
}

impl LinuxTun {
    /// Open `/dev/net/tun` and attach a Layer-3 `IFF_TUN | IFF_NO_PI` device.
    pub fn open(cfg: &LinuxTunConfig) -> Result<Self, TunError> {
        let ifr_name = validate_ifname(&cfg.name)?;
        #[cfg(target_os = "linux")]
        {
            let oflags = O_RDWR | O_CLOEXEC | if cfg.nonblocking { O_NONBLOCK } else { 0 };
            let fd = unsafe { open(b"/dev/net/tun\0".as_ptr().cast::<c_char>(), oflags) };
            if fd < 0 {
                return Err(TunError::AdapterOpenFailed(last_errno()));
            }
            let ifr_flags = IFF_TUN | IFF_NO_PI | if cfg.multi_queue { IFF_MULTI_QUEUE } else { 0 };
            let mut ifr = IfReqFlags { ifr_name, ifr_flags, _pad: [0u8; 22] };
            if unsafe { ioctl(fd, TUNSETIFF as c_ulong, &mut ifr as *mut IfReqFlags) } < 0 {
                let err = last_errno();
                unsafe { close(fd) };
                return Err(TunError::AdapterCreateFailed(err));
            }
            let nul = ifr.ifr_name.iter().position(|&b| b == 0).unwrap_or(IFNAMSIZ);
            let ifname = String::from_utf8_lossy(&ifr.ifr_name[..nul]).into_owned();
            Ok(Self { fd, ifname, mtu: cfg.mtu })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = ifr_name;
            Err(TunError::DllNotFound)
        }
    }

    /// Receive one raw IP packet (`EAGAIN`/`EWOULDBLOCK` -> `WouldBlock`, retries `EINTR`).
    pub fn try_recv(&self, buf: &mut [u8]) -> Result<usize, TunError> {
        if buf.is_empty() {
            return Err(TunError::BufferTooSmall { required: 1, provided: 0 });
        }
        #[cfg(target_os = "linux")]
        loop {
            let n = unsafe { read(self.fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
            if n > 0 { return Ok(n as usize); }
            if n == 0 { return Err(TunError::Closed); }
            match std::io::Error::last_os_error().kind() {
                ErrorKind::Interrupted => continue,
                ErrorKind::WouldBlock => return Err(TunError::WouldBlock),
                _ => return Err(TunError::Closed),
            }
        }
        #[cfg(not(target_os = "linux"))]
        Err(TunError::Closed)
    }

    /// Inject one raw IP packet into the kernel TUN device (retries `EINTR`).
    pub fn send(&self, pkt: &[u8]) -> Result<usize, TunError> {
        if pkt.is_empty() || pkt.len() > 65_535 {
            return Err(TunError::PacketTooLarge(pkt.len()));
        }
        #[cfg(target_os = "linux")]
        loop {
            let n = unsafe { write(self.fd, pkt.as_ptr().cast::<c_void>(), pkt.len()) };
            if n >= 0 { return Ok(n as usize); }
            match std::io::Error::last_os_error().kind() {
                ErrorKind::Interrupted => continue,
                ErrorKind::WouldBlock => return Err(TunError::WouldBlock),
                _ => return Err(TunError::Closed),
            }
        }
        #[cfg(not(target_os = "linux"))]
        Err(TunError::Closed)
    }

    #[inline] pub fn ifname(&self) -> &str { &self.ifname }
    #[inline] pub fn raw_fd(&self) -> i32 { self.fd }
    #[inline] pub fn mtu(&self) -> u32 { self.mtu }
    pub fn ifindex(&self) -> Result<u32, TunError> { if_name_to_index(&self.ifname) }
}

/// Resolve a validated Linux interface name to its kernel `ifindex` via `if_nametoindex(3)`.
pub fn if_name_to_index(name: &str) -> Result<u32, TunError> {
    let c_name = validate_ifname(name)?;
    #[cfg(target_os = "linux")]
    {
        let idx = unsafe { if_nametoindex(c_name.as_ptr().cast::<c_char>()) };
        if idx == 0 { Err(TunError::AdapterOpenFailed(last_errno())) } else { Ok(idx) }
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = c_name; Err(TunError::DllNotFound) }
}

impl Drop for LinuxTun {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if self.fd >= 0 { unsafe { close(self.fd) }; self.fd = -1; }
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn last_errno() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(1) as u32
}
