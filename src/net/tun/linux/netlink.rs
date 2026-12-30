//! Pure-Rust 4-byte-aligned Linux `rtnetlink` message builder and ACK parser.

use super::abi::{
    AF_INET, AF_UNSPEC, EINVAL, IFA_ADDRESS, IFA_LOCAL, IFF_UP, IFLA_MTU, NLMSG_ERROR,
    NLM_F_ACK, NLM_F_CREATE, NLM_F_REPLACE, NLM_F_REQUEST, RTA_DST, RTA_GATEWAY, RTA_OIF,
    RTA_PRIORITY, RTM_DELADDR, RTM_DELROUTE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE, RTN_UNICAST,
    RTPROT_BOOT, RT_SCOPE_UNIVERSE, RT_TABLE_MAIN,
};

const REQ_ACK: u16 = NLM_F_REQUEST | NLM_F_ACK;
const ADD_FLAGS: u16 = REQ_ACK | NLM_F_CREATE | NLM_F_REPLACE;

/// Round a Netlink length up to the mandatory 4-byte boundary (`NLMSG_ALIGN` / `NLA_ALIGN`).
#[inline(always)]
pub const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Pure-Rust 4-byte-aligned builder for Linux `rtnetlink` messages (host byte order).
pub struct NetlinkBuilder {
    buf: Vec<u8>,
}

impl NetlinkBuilder {
    /// Start a Netlink message with a 16-byte `NlMsgHdr` (`nlmsg_len` patched on `finish`).
    pub fn new(msg_type: u16, flags: u16, seq: u32, pid: u32) -> Self {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&pid.to_ne_bytes());
        Self { buf }
    }

    /// Append a fixed payload header (`IfInfoMsg`, `IfAddrMsg`, `RtMsg`) padded to 4 bytes.
    pub fn put_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self.pad4();
        self
    }

    /// Append a 4-byte-aligned `NlAttr` TLV (`nla_len` excludes trailing alignment padding).
    pub fn put_attr(&mut self, attr_type: u16, payload: &[u8]) -> &mut Self {
        let len = 4usize.checked_add(payload.len()).expect("netlink attr length overflow");
        let nla_len = u16::try_from(len).expect("netlink attr exceeds u16::MAX");
        self.buf.extend_from_slice(&nla_len.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.pad4();
        self
    }

    /// Append a host-byte-order `u32` Netlink attribute.
    #[inline]
    pub fn put_attr_u32(&mut self, attr_type: u16, val: u32) -> &mut Self {
        self.put_attr(attr_type, &val.to_ne_bytes())
    }

    /// Finalize 4-byte alignment, patch `nlmsg_len`, and return the serialized wire bytes.
    pub fn finish(mut self) -> Vec<u8> {
        self.pad4();
        let total = u32::try_from(self.buf.len()).expect("netlink message exceeds u32::MAX");
        self.buf[0..4].copy_from_slice(&total.to_ne_bytes());
        self.buf
    }

    #[inline]
    fn pad4(&mut self) {
        let rem = self.buf.len() & 3;
        if rem != 0 { self.buf.resize(self.buf.len() + (4 - rem), 0); }
    }
}

/// Build an `RTM_NEWLINK` message that brings `ifindex` UP (`IFF_UP`) and sets `IFLA_MTU`.
pub fn build_link_up_mtu(seq: u32, ifindex: u32, mtu: u32) -> Vec<u8> {
    let mut b = NetlinkBuilder::new(RTM_NEWLINK, REQ_ACK, seq, 0);
    let mut info = [0u8; 16];
    info[0] = AF_UNSPEC;
    let ifi_idx = i32::try_from(ifindex).expect("ifindex exceeds i32::MAX");
    info[4..8].copy_from_slice(&ifi_idx.to_ne_bytes());
    info[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
    info[12..16].copy_from_slice(&IFF_UP.to_ne_bytes());
    b.put_bytes(&info).put_attr_u32(IFLA_MTU, mtu);
    b.finish()
}

/// Build an `RTM_NEWADDR` or `RTM_DELADDR` message assigning/removing an IPv4 CIDR on `ifindex`.
pub fn build_addr_v4(seq: u32, ifindex: u32, ip: [u8; 4], prefix_len: u8, delete: bool) -> Vec<u8> {
    let (ty, flags) = if delete { (RTM_DELADDR, REQ_ACK) } else { (RTM_NEWADDR, ADD_FLAGS) };
    let mut b = NetlinkBuilder::new(ty, flags, seq, 0);
    let mut msg = [AF_INET, prefix_len, 0, RT_SCOPE_UNIVERSE, 0, 0, 0, 0];
    msg[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    b.put_bytes(&msg).put_attr(IFA_LOCAL, &ip).put_attr(IFA_ADDRESS, &ip);
    b.finish()
}

/// Build an `RTM_NEWROUTE` or `RTM_DELROUTE` IPv4 unicast route in `RT_TABLE_MAIN`.
pub fn build_route_v4(
    seq: u32,
    dst: [u8; 4],
    prefix_len: u8,
    gw: Option<[u8; 4]>,
    oif: Option<u32>,
    metric: Option<u32>,
    delete: bool,
) -> Vec<u8> {
    let (ty, flags) = if delete { (RTM_DELROUTE, REQ_ACK) } else { (RTM_NEWROUTE, ADD_FLAGS) };
    let mut b = NetlinkBuilder::new(ty, flags, seq, 0);
    let rt = [
        AF_INET, prefix_len, 0, 0, RT_TABLE_MAIN, RTPROT_BOOT, RT_SCOPE_UNIVERSE, RTN_UNICAST,
        0, 0, 0, 0,
    ];
    b.put_bytes(&rt);
    if prefix_len > 0 { b.put_attr(RTA_DST, &dst); }
    if let Some(gateway) = gw { b.put_attr(RTA_GATEWAY, &gateway); }
    if let Some(ifindex) = oif { b.put_attr_u32(RTA_OIF, ifindex); }
    if let Some(prio) = metric { b.put_attr_u32(RTA_PRIORITY, prio); }
    b.finish()
}

/// Parse an `NLMSG_ERROR` ACK for `expected_seq`: `Ok(())` on `error == 0`, else `Err(errno)`.
/// Negates Linux's negative `nlmsgerr.error` wire value (e.g. `-17` -> `Err(17)` = `EEXIST`).
pub fn parse_nlmsg_ack(resp: &[u8], expected_seq: u32) -> Result<(), i32> {
    let mut off = 0usize;
    while resp.len().saturating_sub(off) >= 16 {
        let len = usize::try_from(u32::from_ne_bytes(resp[off..off + 4].try_into().unwrap()))
            .map_err(|_| EINVAL)?;
        let ty = u16::from_ne_bytes(resp[off + 4..off + 6].try_into().unwrap());
        let seq = u32::from_ne_bytes(resp[off + 8..off + 12].try_into().unwrap());
        if len < 16 || off.saturating_add(len) > resp.len() {
            return Err(EINVAL);
        }
        if ty == NLMSG_ERROR && seq == expected_seq {
            if len < 20 { return Err(EINVAL); }
            let code = i32::from_ne_bytes(resp[off + 16..off + 20].try_into().unwrap());
            return if code == 0 {
                Ok(())
            } else {
                Err(if code < 0 { code.saturating_neg() } else { code })
            };
        }
        off = off.saturating_add(nlmsg_align(len));
    }
    Err(EINVAL)
}
