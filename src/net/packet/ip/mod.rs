//! Zero-copy L3 (IPv4 / IPv6) packet parsers and mutable in-place rewriters.

pub mod ipv4;
pub mod ipv4_mut;
pub mod ipv6;
pub mod ipv6_mut;

pub use ipv4::{Ipv4Packet, IPV4_MIN_HEADER_LEN};
pub use ipv4_mut::Ipv4PacketMut;
pub use ipv6::{Ipv6Packet, IPV6_HEADER_LEN};
pub use ipv6_mut::Ipv6PacketMut;
