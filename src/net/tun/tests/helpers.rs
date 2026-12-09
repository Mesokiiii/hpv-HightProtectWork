//! Raw IPv4+UDP, IPv4+TCP, and IPv4+UDP/DNS packet builders with valid RFC 1071 checksums.

use crate::net::packet::{
    Ipv4PacketMut, TcpSegmentMut, UdpDatagramMut, IPPROTO_TCP, IPPROTO_UDP,
};

/// Build a valid IPv4 + UDP packet with computed RFC 1071 IPv4 and UDP checksums.
pub fn build_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = (20 + udp_len as usize) as u16;
    let mut buf = vec![0u8; total_len as usize];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    buf[8] = 64;
    buf[9] = IPPROTO_UDP;
    buf[12..16].copy_from_slice(&src_ip);
    buf[16..20].copy_from_slice(&dst_ip);
    buf[20..22].copy_from_slice(&src_port.to_be_bytes());
    buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
    buf[24..26].copy_from_slice(&udp_len.to_be_bytes());
    buf[28..].copy_from_slice(payload);

    let mut ip = Ipv4PacketMut::parse(&mut buf).expect("valid ipv4");
    ip.recompute_checksum();
    let mut udp = UdpDatagramMut::parse(ip.payload_mut()).expect("valid udp");
    udp.recompute_ipv4_checksum(src_ip, dst_ip);
    buf
}

/// Build a valid IPv4 + TCP packet with computed RFC 1071 IPv4 and TCP checksums.
pub fn build_ipv4_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (40 + payload.len()) as u16;
    let mut buf = vec![0u8; total_len as usize];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&total_len.to_be_bytes());
    buf[8] = 64;
    buf[9] = IPPROTO_TCP;
    buf[12..16].copy_from_slice(&src_ip);
    buf[16..20].copy_from_slice(&dst_ip);
    buf[20..22].copy_from_slice(&src_port.to_be_bytes());
    buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
    buf[32] = 0x50; // data offset = 5 (20 bytes)
    buf[33] = flags;
    buf[34..36].copy_from_slice(&65535u16.to_be_bytes());
    buf[40..].copy_from_slice(payload);

    let mut ip = Ipv4PacketMut::parse(&mut buf).expect("valid ipv4");
    ip.recompute_checksum();
    let mut tcp = TcpSegmentMut::parse(ip.payload_mut()).expect("valid tcp");
    tcp.recompute_ipv4_checksum(src_ip, dst_ip);
    buf
}

/// Build a minimal RFC 1035 DNS A-record query payload for a dotted domain name.
pub fn build_dns_query_payload(domain: &str) -> Vec<u8> {
    let mut out = vec![
        0x12, 0x34, // ID
        0x01, 0x00, // Standard query, RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in domain.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0x00); // root label
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    out
}
