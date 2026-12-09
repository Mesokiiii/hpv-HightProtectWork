//! Tests for O(1) RFC 1624 NAT rewrites across IPv4, TCP, and UDP.

use crate::net::packet::ip::ipv4::Ipv4PacketMut;
use crate::net::packet::transport::tcp::{TcpSegment, TcpSegmentMut, ACK};
use crate::net::packet::transport::udp::{UdpDatagram, UdpDatagramMut};

#[test]
fn ipv4_tcp_nat_incremental_matches_full_recompute() {
    let old_src = [192, 168, 1, 50];
    let old_dst = [93, 184, 216, 34];
    let new_src = [10, 66, 0, 2];
    let new_dst = [1, 1, 1, 1];

    let mut buf = [0u8; 47]; // 20B IPv4 + 20B TCP + 7B odd payload
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&47u16.to_be_bytes());
    buf[8] = 64;
    buf[9] = 6;
    buf[12..16].copy_from_slice(&old_src);
    buf[16..20].copy_from_slice(&old_dst);
    buf[20..22].copy_from_slice(&49152u16.to_be_bytes());
    buf[22..24].copy_from_slice(&443u16.to_be_bytes());
    buf[32] = 5 << 4;
    buf[33] = ACK;
    buf[40..47].copy_from_slice(b"new_hpw");

    {
        let mut ip = Ipv4PacketMut::parse(&mut buf).unwrap();
        ip.recompute_checksum();
        TcpSegmentMut::parse(ip.payload_mut())
            .unwrap()
            .recompute_ipv4_checksum(old_src, old_dst);
    }

    let mut inc = buf;
    {
        let mut ip = Ipv4PacketMut::parse(&mut inc).unwrap();
        ip.rewrite_src_dst_incremental(new_src, new_dst);
        ip.set_ttl_incremental(63);
        let mut tcp = TcpSegmentMut::parse(ip.payload_mut()).unwrap();
        tcp.rewrite_ports_incremental(55555, 8443);
        tcp.update_checksum_ipv4_addrs_incremental(old_src, old_dst, new_src, new_dst);
        assert!(ip.verify_checksum());
        assert!(TcpSegment::parse(ip.payload()).unwrap().verify_ipv4_checksum(new_src, new_dst));
    }

    let mut full = inc;
    {
        let mut ip = Ipv4PacketMut::parse(&mut full).unwrap();
        ip.recompute_checksum();
        TcpSegmentMut::parse(ip.payload_mut())
            .unwrap()
            .recompute_ipv4_checksum(new_src, new_dst);
    }
    assert_eq!(inc, full);
}

#[test]
fn udp_parse_and_incremental_nat_with_rfc768_zero_rule() {
    let old_src = [10, 0, 0, 1];
    let old_dst = [8, 8, 8, 8];
    let new_src = [172, 16, 0, 9];
    let new_dst = [1, 1, 1, 1];
    let mut buf = [0u8; 13];
    buf[0..2].copy_from_slice(&53000u16.to_be_bytes());
    buf[2..4].copy_from_slice(&53u16.to_be_bytes());
    buf[4..6].copy_from_slice(&13u16.to_be_bytes());
    buf[8..13].copy_from_slice(b"query");

    // Disabled checksum (0x0000) stays 0x0000 on incremental rewrite.
    let mut no_csum = buf;
    {
        let mut u = UdpDatagramMut::parse(&mut no_csum).unwrap();
        u.rewrite_port_incremental(60000, 5353);
        u.update_checksum_ipv4_addrs_incremental(old_src, old_dst, new_src, new_dst);
        assert_eq!(u.checksum(), 0);
        assert!(u.as_datagram().verify_ipv4_checksum(new_src, new_dst));
    }

    // Active checksum updated incrementally matches full recompute.
    let mut active = buf;
    {
        let mut u = UdpDatagramMut::parse(&mut active).unwrap();
        u.recompute_ipv4_checksum(old_src, old_dst);
        assert_ne!(u.checksum(), 0);
        u.rewrite_port_incremental(60000, 5353);
        u.update_checksum_ipv4_addrs_incremental(old_src, old_dst, new_src, new_dst);
        let d = UdpDatagram::parse(&active).unwrap();
        assert_eq!((d.src_port(), d.dst_port(), d.len()), (60000, 5353, 13));
        assert_eq!(d.payload(), b"query");
        assert!(d.verify_ipv4_checksum(new_src, new_dst));
    }
    let mut full = active;
    UdpDatagramMut::parse(&mut full)
        .unwrap()
        .recompute_ipv4_checksum(new_src, new_dst);
    assert_eq!(active, full);
}
