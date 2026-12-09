//! Tests for `FlowKey` hashing, `NatTable` O(1) operations, and `TunNatEngine` IPv4 NAT.

use super::helpers::{build_dns_query_payload, build_ipv4_tcp, build_ipv4_udp};
use crate::net::packet::{Ipv4Packet, TcpSegment, UdpDatagram, IPPROTO_TCP, IPPROTO_UDP, SYN};
use crate::net::tun::{FlowKey, NatTable, TunError, TunNatEngine};
use crate::routing::RouteAction;

#[test]
fn flow_key_wyhash_avalanche_and_distinctness() {
    let base = FlowKey::new(0x0A00_0001, 0x0808_0808, 12345, 53, IPPROTO_UDP);
    let h0 = base.hash_u64();
    let variants = [
        FlowKey::new(0x0A00_0002, 0x0808_0808, 12345, 53, IPPROTO_UDP),
        FlowKey::new(0x0A00_0001, 0x0808_0809, 12345, 53, IPPROTO_UDP),
        FlowKey::new(0x0A00_0001, 0x0808_0808, 12346, 53, IPPROTO_UDP),
        FlowKey::new(0x0A00_0001, 0x0808_0808, 12345, 54, IPPROTO_UDP),
        FlowKey::new(0x0A00_0001, 0x0808_0808, 12345, 53, IPPROTO_TCP),
    ];
    for v in variants {
        let hv = v.hash_u64();
        assert_ne!(h0, hv);
        assert!((h0 ^ hv).count_ones() >= 12, "weak avalanche on 1-bit delta");
    }
}

#[test]
fn nat_table_o1_insert_collision_delete_and_expiry() {
    let mut tbl = NatTable::<32>::new(40_000);
    let max = NatTable::<32>::max_entries();
    assert_eq!(max, 24);

    let mut ports = Vec::with_capacity(max);
    for i in 0..max {
        let key = FlowKey::new(0xC0A8_0101, 0x0101_0101, 20000 + i as u16, 443, IPPROTO_TCP);
        let ts = if i < 10 { 1_000 } else { 5_000 };
        let (entry, is_new) = tbl
            .lookup_or_insert(key, ts, RouteAction::Proxy.as_u8())
            .expect("insert under load limit");
        assert!(is_new);
        ports.push((key, entry.nat_port));
    }
    assert_eq!(tbl.len(), max);

    let overflow = FlowKey::new(0xC0A8_0101, 0x0101_0101, 60000, 443, IPPROTO_TCP);
    assert_eq!(tbl.lookup_or_insert(overflow, 5_000, 0), Err(TunError::NatTableFull));

    for &(key, nat_port) in &ports {
        assert_eq!(tbl.get(&key).unwrap().nat_port, nat_port);
        assert_eq!(tbl.lookup_by_nat_port(nat_port).unwrap().key, key);
    }

    assert_eq!(tbl.evict_expired(4_500, 3_000), 10);
    assert_eq!(tbl.len(), max - 10);

    for &(key, nat_port) in &ports[10..] {
        assert_eq!(tbl.get(&key).unwrap().nat_port, nat_port);
        assert_eq!(tbl.lookup_by_nat_port(nat_port).unwrap().key, key);
    }
    for &(_, nat_port) in &ports[..10] {
        assert!(tbl.lookup_by_nat_port(nat_port).is_none());
    }

    let (reused, is_new) = tbl.lookup_or_insert(overflow, 6_000, 1).unwrap();
    assert!(is_new);
    assert!((40_000..40_032).contains(&reused.nat_port));
}

#[test]
fn tun_nat_engine_udp_dns_outbound_and_inbound_checksums() {
    let (nat_ip, client_ip, dns_ip) = ([10, 0, 0, 2], [192, 168, 1, 50], [8, 8, 8, 8]);
    let mut engine = TunNatEngine::<128>::new(nat_ip);

    let dns_q = build_dns_query_payload("api.example.com");
    let mut out_pkt = build_ipv4_udp(client_ip, dns_ip, 54321, 53, &dns_q);
    assert!(Ipv4Packet::parse(&out_pkt).unwrap().verify_checksum());

    let res = engine
        .process_outbound_ipv4(&mut out_pkt, 1000, RouteAction::Proxy.as_u8())
        .unwrap();
    assert!(res.is_new_flow);
    assert_eq!(res.dns_qname(), Some("api.example.com"));
    assert_eq!(res.action(), Some(RouteAction::Proxy));

    let ip_after = Ipv4Packet::parse(&out_pkt).unwrap();
    assert_eq!(ip_after.src_ip(), nat_ip);
    assert_eq!(ip_after.dst_ip(), dns_ip);
    assert!(ip_after.verify_checksum());
    let udp_after = UdpDatagram::parse(ip_after.payload()).unwrap();
    assert_eq!(udp_after.src_port(), res.nat_port);
    assert!(udp_after.verify_ipv4_checksum(nat_ip, dns_ip));

    // Spoofed packet from unrelated remote IP must be ignored.
    let mut spoof = build_ipv4_udp([1, 2, 3, 4], nat_ip, 53, res.nat_port, b"spoof");
    assert_eq!(engine.process_inbound_ipv4(&mut spoof, 1100).unwrap(), None);

    // Reply restores original client IP & port with valid RFC 1071 checksums.
    let mut in_pkt = build_ipv4_udp(dns_ip, nat_ip, 53, res.nat_port, b"\x12\x34resp");
    let in_res = engine.process_inbound_ipv4(&mut in_pkt, 1200).unwrap().unwrap();
    assert_eq!(in_res.orig_key, res.orig_key);

    let ip_in = Ipv4Packet::parse(&in_pkt).unwrap();
    assert_eq!(ip_in.dst_ip(), client_ip);
    assert!(ip_in.verify_checksum());
    let udp_in = UdpDatagram::parse(ip_in.payload()).unwrap();
    assert_eq!(udp_in.dst_port(), 54321);
    assert!(udp_in.verify_ipv4_checksum(dns_ip, client_ip));
}

#[test]
fn tun_nat_engine_tcp_outbound_and_inbound_checksums() {
    let (nat_ip, client_ip, server_ip) = ([10, 8, 0, 1], [172, 16, 0, 42], [93, 184, 216, 34]);
    let mut engine = TunNatEngine::<128>::new(nat_ip);

    let mut syn = build_ipv4_tcp(client_ip, server_ip, 49152, 443, SYN, b"hello-pq");
    let out = engine
        .process_outbound_ipv4(&mut syn, 2000, RouteAction::Direct.as_u8())
        .unwrap();
    let ip_out = Ipv4Packet::parse(&syn).unwrap();
    assert!(ip_out.verify_checksum());
    let tcp_out = TcpSegment::parse(ip_out.payload()).unwrap();
    assert_eq!(tcp_out.src_port(), out.nat_port);
    assert!(tcp_out.verify_ipv4_checksum(nat_ip, server_ip));

    let mut reply = build_ipv4_tcp(server_ip, nat_ip, 443, out.nat_port, SYN, b"ack-pq");
    let rev = engine.process_inbound_ipv4(&mut reply, 2100).unwrap().unwrap();
    assert_eq!(rev.nat_port, out.nat_port);
    let ip_in = Ipv4Packet::parse(&reply).unwrap();
    assert_eq!(ip_in.dst_ip(), client_ip);
    assert!(ip_in.verify_checksum());
    let tcp_in = TcpSegment::parse(ip_in.payload()).unwrap();
    assert_eq!(tcp_in.dst_port(), 49152);
    assert!(tcp_in.verify_ipv4_checksum(server_ip, client_ip));
}
