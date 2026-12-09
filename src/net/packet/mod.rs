//! Zero-copy L3/L4/DNS packet parser & 64-bit SWAR checksum engine.
//!
//! Pure slice borrows, zero heap allocations, O(1) RFC 1624 NAT checksum updates.

pub mod checksum;
pub mod ip;
pub mod transport;

#[cfg(test)]
mod tests;

pub use checksum::rfc1071::{
    finish_checksum, finish_udp_checksum, incremental_update_u16, incremental_update_u32,
    incremental_update_udp_u16, incremental_update_udp_u32, internet_checksum,
    ipv4_pseudo_checksum, ipv6_pseudo_checksum,
};
pub use checksum::swar_sum::checksum_accumulate_u64;
pub use ip::ipv4::{Ipv4Packet, Ipv4PacketMut, IPV4_MIN_HEADER_LEN};
pub use ip::ipv6::{Ipv6Packet, Ipv6PacketMut, IPV6_HEADER_LEN};
pub use transport::dns::{extract_qname, parse_dns_question, DnsHeader, DnsQuestion};
pub use transport::tcp::{TcpSegment, TcpSegmentMut, ACK, CWR, ECE, FIN, PSH, RST, SYN, URG};
pub use transport::udp::{UdpDatagram, UdpDatagramMut, UDP_HEADER_LEN};

/// Common IP protocol numbers (IANA).
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;

/// Zero-allocation error type for packet framing, checksum, and DNS parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketError {
    /// Buffer shorter than the minimum header or a referenced field.
    Truncated,
    /// Unexpected IP version nibble (expected 4 or 6).
    InvalidVersion(u8),
    /// Declared header length smaller than protocol minimum.
    InvalidHeaderLen(usize),
    /// Declared packet/segment/datagram length inconsistent with buffer size.
    InvalidLength { declared: usize, available: usize },
    /// Header or transport checksum mismatch.
    BadChecksum,
    /// DNS label contains reserved top bits (`0x40`/`0x80`).
    InvalidDnsLabel,
    /// DNS compression pointer forms a loop, points into header, or exceeds jump cap.
    DnsPointerLoop,
    /// Decoded DNS QNAME exceeds the 255-byte RFC 1035 maximum.
    DnsNameTooLong,
    /// DNS packet declares `QDCOUNT == 0`.
    DnsNoQuestion,
}

impl core::fmt::Display for PacketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => write!(f, "packet buffer truncated"),
            Self::InvalidVersion(v) => write!(f, "invalid IP version: {}", v),
            Self::InvalidHeaderLen(n) => write!(f, "invalid header length: {} bytes", n),
            Self::InvalidLength {
                declared,
                available,
            } => write!(
                f,
                "invalid declared length {} for {} available bytes",
                declared, available
            ),
            Self::BadChecksum => write!(f, "packet checksum mismatch"),
            Self::InvalidDnsLabel => write!(f, "invalid DNS label prefix bits"),
            Self::DnsPointerLoop => write!(f, "malicious or cyclic DNS compression pointer"),
            Self::DnsNameTooLong => write!(f, "decoded DNS QNAME exceeds 255 bytes"),
            Self::DnsNoQuestion => write!(f, "DNS message has zero questions"),
        }
    }
}

impl std::error::Error for PacketError {}
