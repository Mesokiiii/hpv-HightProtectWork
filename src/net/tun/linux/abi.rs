//! Linux kernel C-ABI constants and `#[repr(C)]` structs for `/dev/net/tun` and `rtnetlink`.

use crate::net::tun::TunError;

pub const IFNAMSIZ: usize = 16;
pub const IFF_TUN: u16 = 0x0001;
pub const IFF_NO_PI: u16 = 0x1000;
pub const IFF_MULTI_QUEUE: u16 = 0x0100;
pub const IFF_UP: u32 = 0x1;
pub const IFF_RUNNING: u32 = 0x40;
/// Linux x86_64/aarch64 ioctls: `_IOW('T', 202, int)` and `_IOW('T', 203, int)`.
pub const TUNSETIFF: u64 = 0x4004_54CA;
pub const TUNSETPERSIST: u64 = 0x4004_54CB;

pub const AF_UNSPEC: u8 = 0;
pub const AF_INET: u8 = 2;
pub const AF_NETLINK: i32 = 16;
pub const NETLINK_ROUTE: i32 = 0;
pub const SOCK_RAW: i32 = 3;
pub const SOCK_CLOEXEC: i32 = 0x80000;
pub const O_RDWR: i32 = 2;
pub const O_NONBLOCK: i32 = 0x800;
pub const O_CLOEXEC: i32 = 0x80000;
pub const SOL_SOCKET: i32 = 1;
pub const SO_RCVBUF: i32 = 8;

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EEXIST: i32 = 17;
pub const EINVAL: i32 = 22;
pub const EADDRINUSE: i32 = 98;

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLMSG_ERROR: u16 = 2;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;

pub const RT_TABLE_MAIN: u8 = 254;
pub const RTPROT_BOOT: u8 = 3;
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RTN_UNICAST: u8 = 1;
pub const IFLA_MTU: u16 = 4;
pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;

/// `struct ifreq` flags view (40 bytes on Linux x86_64/aarch64).
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IfReqFlags {
    pub ifr_name: [u8; IFNAMSIZ],
    pub ifr_flags: u16,
    pub _pad: [u8; 22],
}

/// `struct nlmsghdr` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

/// `struct ifinfomsg` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IfInfoMsg {
    pub ifi_family: u8,
    pub _pad: u8,
    pub ifi_type: u16,
    pub ifi_index: i32,
    pub ifi_flags: u32,
    pub ifi_change: u32,
}

/// `struct ifaddrmsg` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IfAddrMsg {
    pub ifa_family: u8,
    pub ifa_prefixlen: u8,
    pub ifa_flags: u8,
    pub ifa_scope: u8,
    pub ifa_index: u32,
}

/// `struct rtmsg` (12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RtMsg {
    pub rtm_family: u8,
    pub rtm_dst_len: u8,
    pub rtm_src_len: u8,
    pub rtm_tos: u8,
    pub rtm_table: u8,
    pub rtm_protocol: u8,
    pub rtm_scope: u8,
    pub rtm_type: u8,
    pub rtm_flags: u32,
}

/// `struct nlattr` / `struct rtattr` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NlAttr {
    pub nla_len: u16,
    pub nla_type: u16,
}

/// `struct sockaddr_nl` (12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SockAddrNl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
}

/// Validate a Linux interface name (`1..=15` ASCII `[A-Za-z0-9_-]`) into a NUL-padded buffer.
pub fn validate_ifname(name: &str) -> Result<[u8; IFNAMSIZ], TunError> {
    let bytes = name.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() < IFNAMSIZ
        && bytes.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !ok {
        return Err(TunError::AdapterCreateFailed(EINVAL as u32));
    }
    let mut out = [0u8; IFNAMSIZ];
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(out)
}
