//! Native Linux `/dev/net/tun` driver and pure-Rust `rtnetlink` interface/IP/route configurator.

pub mod abi;
pub mod device;
pub mod netlink;
pub mod route;
pub mod socket;

#[cfg(test)]
mod tests;

pub use abi::{
    validate_ifname, IfAddrMsg, IfInfoMsg, IfReqFlags, NlAttr, NlMsgHdr, RtMsg, SockAddrNl,
};
pub use device::{if_name_to_index, LinuxTun, LinuxTunConfig};
pub use netlink::{
    build_addr_v4, build_link_up_mtu, build_route_v4, nlmsg_align, parse_nlmsg_ack, NetlinkBuilder,
};
pub use route::{apply_netlink_messages, LinuxRouteGuard, LinuxRoutePlan};
