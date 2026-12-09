//! Core tests: SWAR RFC 1071 checksum, RFC 1624 delta, IPv4, IPv6, and TCP parsing.

use crate::net::packet::checksum::rfc1071::{
    finish_checksum, incremental_update_u16, internet_checksum, ipv6_pseudo_checksum,
};
use crate::net::packet::checksum::swar_sum::checksum_accumulate_u64;
use crate::net::packet::ip::ipv4::Ipv4Packet;
use crate::net::packet::ip::ipv6::{Ipv6Packet, Ipv6PacketMut};
use crate::net::packet::transport::tcp::{TcpSegment, TcpSegmentMut, ACK, PSH, SYN};
use crate::net::packet::PacketError;

fn reference_rfc1071(data: &[u8]) -> u16 {
    let (mut sum, mut i) = (0u32, 0usize);
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn swar_checksum_matches_rfc1071_sample_and_all_lengths() {
    // RFC 1071 Section 3 numerical example -> 0x220d.
    let sample = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(internet_checksum(&sample), 0x220d);
    assert_eq!(reference_rfc1071(&sample), 0x220d);

    let mut buf = [0u8; 1501];
    for (idx, b) in buf.iter_mut().enumerate() {
        *b = ((idx.wrapping_mul(73).wrapping_add(19)) & 0xFF) as u8;
    }
    for len in 0..=160 {
        assert_eq!(internet_checksum(&buf[..len]), reference_rfc1071(&buf[..len]));
    }
    assert_eq!(internet_checksum(&buf[..1500]), reference_rfc1071(&buf[..1500]));
    assert_eq!(internet_checksum(&buf[..1501]), reference_rfc1071(&buf[..1501]));
}

#[test]
fn rfc1624_incremental_handles_minus_zero_edge_case() {
    let mut pkt = [0xCD, 0x7A, 0x55, 0x55];
    let old_csum = internet_checksum(&pkt);
    assert_eq!(old_csum, 0xDD2F);
    pkt[2] = 0x32;
    pkt[3] = 0x85;
    let full_new = internet_checksum(&pkt);
    assert_eq!(full_new, 0x0000);
    assert_eq!(incremental_update_u16(old_csum, 0x5555, 0x3285), full_new);
    assert_eq!(incremental_update_u16(0x0000, 0x3285, 0x5555), 0xDD2F);
}

#[test]
fn ipv4_parse_fields_checksum_and_errors() {
    let mut buf: [u8; 26] = [
        0x45, 0x28, 0x00, 0x18, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 0, 0, 1, 10,
        0, 0, 2, 0xDE, 0xAD, 0xBE, 0xEF, 0xFF, 0xFF,
    ];
    let csum = internet_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&csum.to_be_bytes());

    let pkt = Ipv4Packet::parse(&buf).unwrap();
    assert_eq!((pkt.version(), pkt.ihl(), pkt.dscp(), pkt.total_len()), (4, 5, 10, 24));
    assert_eq!((pkt.ttl(), pkt.protocol()), (64, 6));
    assert_eq!((pkt.src_ip(), pkt.dst_ip()), ([10, 0, 0, 1], [10, 0, 0, 2]));
    assert_eq!(pkt.payload(), &[0xDE, 0xAD, 0xBE, 0xEF]);
    assert!(pkt.verify_checksum());

    assert_eq!(Ipv4Packet::parse(&buf[..10]), Err(PacketError::Truncated));
    let mut bad_ver = buf;
    bad_ver[0] = 0x65;
    assert_eq!(Ipv4Packet::parse(&bad_ver), Err(PacketError::InvalidVersion(6)));
    let mut bad_ihl = buf;
    bad_ihl[0] = 0x43;
    assert_eq!(Ipv4Packet::parse(&bad_ihl), Err(PacketError::InvalidHeaderLen(12)));
}

#[test]
fn ipv6_and_tcp_zero_copy_parsing_and_checksums() {
    let src6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let mut v6 = [0u8; 65];
    v6[0..4].copy_from_slice(&[0x61, 0x23, 0x45, 0x67]); // v6, tc=0x12, flow=0x34567
    v6[4..6].copy_from_slice(&25u16.to_be_bytes());
    v6[6] = 6;
    v6[7] = 64;
    v6[8..24].copy_from_slice(&src6);
    v6[24..40].copy_from_slice(&dst6);

    let tcp = &mut v6[40..65];
    tcp[0..2].copy_from_slice(&51500u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[4..8].copy_from_slice(&0x11223344u32.to_be_bytes());
    tcp[8..12].copy_from_slice(&0x55667788u32.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = SYN | ACK | PSH;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..25].copy_from_slice(b"hello");
    let csum = finish_checksum(ipv6_pseudo_checksum(src6, dst6, 6, 25) + checksum_accumulate_u64(tcp));
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());

    let pkt = Ipv6Packet::parse(&v6).unwrap();
    assert_eq!((pkt.flow_label(), pkt.payload_len(), pkt.next_header(), pkt.hop_limit()), (0x34567, 25, 6, 64));
    assert_eq!((pkt.src_ip(), pkt.dst_ip()), (src6, dst6));

    let seg = TcpSegment::parse(pkt.payload()).unwrap();
    assert_eq!((seg.src_port(), seg.dst_port(), seg.data_offset()), (51500, 443, 5));
    assert_eq!((seg.seq(), seg.ack(), seg.window()), (0x11223344, 0x55667788, 65535));
    assert!(seg.has_flag(SYN | ACK));
    assert_eq!(seg.payload(), b"hello");
    assert!(seg.verify_ipv6_checksum(src6, dst6));

    let mut v6_mut = Ipv6PacketMut::parse(&mut v6).unwrap();
    v6_mut.set_hop_limit(32);
    assert_eq!(v6_mut.as_packet().hop_limit(), 32);
    assert!(TcpSegmentMut::parse(v6_mut.payload_mut()).is_ok());
}
