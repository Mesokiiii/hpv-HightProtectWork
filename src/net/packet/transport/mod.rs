//! Zero-copy L4 (TCP / UDP) parsers, mutable NAT rewriters, and DNS inspector.

pub mod dns;
pub mod tcp;
pub mod tcp_mut;
pub mod udp;
pub mod udp_mut;

pub use dns::{extract_qname, parse_dns_question, DnsHeader, DnsQuestion};
pub use tcp::{TcpSegment, ACK, CWR, ECE, FIN, PSH, RST, SYN, TCP_MIN_HEADER_LEN, URG};
pub use tcp_mut::TcpSegmentMut;
pub use udp::{UdpDatagram, UDP_HEADER_LEN};
pub use udp_mut::UdpDatagramMut;
