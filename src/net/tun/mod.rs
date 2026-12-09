//! Pure-Rust Wintun & Linux `/dev/net/tun` drivers, `rtnetlink`, loopback TUN, and O(1) NAT.

pub mod linux;
pub mod nat;
pub mod wintun;

#[cfg(test)]
mod tests;

pub use linux::{
    apply_netlink_messages, build_addr_v4, build_link_up_mtu, build_route_v4, parse_nlmsg_ack,
    LinuxRouteGuard, LinuxRoutePlan, LinuxTun, LinuxTunConfig, NetlinkBuilder,
};
pub use nat::{
    FlowEntry, FlowKey, InboundNatResult, NatTable, OutboundNatResult, TunNatEngine,
    DEFAULT_NAT_CAP, DEFAULT_NAT_PORT_BASE,
};
pub use wintun::{Guid, LoopbackTun, ReceivedPacket, WintunAdapter, WintunLib, WintunSession};

use core::fmt;

/// Errors produced by the Wintun driver wrapper or the O(1) NAT engine.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum TunError {
    /// `wintun.dll` could not be loaded on this system.
    DllNotFound,
    /// A required Wintun C-ABI symbol was missing from the loaded DLL.
    SymbolMissing(&'static str),
    /// `WintunCreateAdapter` failed with the reported Win32 error code.
    AdapterCreateFailed(u32),
    /// `WintunOpenAdapter` failed with the reported Win32 error code.
    AdapterOpenFailed(u32),
    /// `WintunStartSession` failed with the reported Win32 error code.
    SessionStartFailed(u32),
    /// Ring capacity is not a power of two within `[0x20000, 0x4000000]`.
    InvalidRingCapacity(u32),
    /// No packet is currently available in the receive ring.
    WouldBlock,
    /// Caller buffer is too small to hold the received IP packet.
    BufferTooSmall { required: usize, provided: usize },
    /// Packet length is zero or exceeds the ring maximum packet size.
    PacketTooLarge(usize),
    /// The fixed-size O(1) NAT table reached its maximum load capacity.
    NatTableFull,
    /// The IPv4 / L4 packet header is truncated or invalid.
    MalformedPacket,
    /// L4 protocol is not supported by the NAT engine (only TCP/UDP).
    UnsupportedProtocol(u8),
    /// The underlying TUN device or loopback channel is closed.
    Closed,
}

impl fmt::Display for TunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DllNotFound => f.write_str("wintun.dll not found"),
            Self::SymbolMissing(s) => write!(f, "missing wintun symbol: {s}"),
            Self::AdapterCreateFailed(e) => write!(f, "WintunCreateAdapter failed (win32={e})"),
            Self::AdapterOpenFailed(e) => write!(f, "WintunOpenAdapter failed (win32={e})"),
            Self::SessionStartFailed(e) => write!(f, "WintunStartSession failed (win32={e})"),
            Self::InvalidRingCapacity(c) => write!(f, "invalid wintun ring capacity: {c:#x}"),
            Self::WouldBlock => f.write_str("no packet available"),
            Self::BufferTooSmall { required, provided } => {
                write!(f, "buffer too small: need {required}, got {provided}")
            }
            Self::PacketTooLarge(n) => write!(f, "invalid packet size: {n}"),
            Self::NatTableFull => f.write_str("NAT table capacity reached"),
            Self::MalformedPacket => f.write_str("malformed IPv4/L4 packet"),
            Self::UnsupportedProtocol(p) => write!(f, "unsupported IP protocol: {p}"),
            Self::Closed => f.write_str("TUN device closed"),
        }
    }
}

impl std::error::Error for TunError {}
