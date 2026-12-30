//! Targeted regression tests for NAT fragmentation drop, FIFO port cooldown, and DNS validation.

use super::helpers::{build_dns_query_payload, build_ipv4_udp};
use crate::net::packet::{Ipv4PacketMut, IPPROTO_TCP};
use crate::net::tun::{FlowKey, NatTable, TunError, TunNatEngine};
use crate::routing::{RouteAction, RoutingEngine};

#[test]
fn nat_drops_fragmented_ipv4_outbound_inbound_and_routed() {
    let (nat_ip, client_ip, dst_ip) = ([10, 0, 0, 2], [192, 168, 1, 20], [8, 8, 8, 8]);
    let mut engine = TunNatEngine::<64>::new(nat_ip);
    let router = RoutingEngine::new();

    // More-Fragments (MF=1) packet must be rejected on outbound, routed, and inbound paths.
    let mut mf_pkt = build_ipv4_udp(client_ip, dst_ip, 50000, 53, &build_dns_query_payload("a.test"));
    mf_pkt[6] |= 0x20;
    Ipv4PacketMut::parse(&mut mf_pkt).unwrap().recompute_checksum();
    assert!(matches!(
        engine.process_outbound_ipv4(&mut mf_pkt, 100, RouteAction::Proxy.as_u8()),
        Err(TunError::MalformedPacket)
    ));
    assert!(matches!(
        engine.process_outbound_ipv4_routed(&mut mf_pkt, 100, &router, None),
        Err(TunError::MalformedPacket)
    ));
    assert_eq!(engine.table().len(), 0);

    // Non-zero fragment offset packet must also be rejected.
    let mut off_pkt = build_ipv4_udp(dst_ip, nat_ip, 53, 40000, b"frag");
    off_pkt[7] = 8;
    Ipv4PacketMut::parse(&mut off_pkt).unwrap().recompute_checksum();
    assert_eq!(engine.process_inbound_ipv4(&mut off_pkt, 200), Err(TunError::MalformedPacket));
}

#[test]
fn nat_fifo_port_cooldown_and_dns_query_guards() {
    let mut tbl = NatTable::<16>::with_seed(40_000, 0x1234_5678);
    let k1 = FlowKey::new(1, 2, 1000, 443, IPPROTO_TCP);
    let k2 = FlowKey::new(1, 2, 1001, 443, IPPROTO_TCP);
    let k3 = FlowKey::new(1, 2, 1002, 443, IPPROTO_TCP);
    let k4 = FlowKey::new(1, 2, 1003, 443, IPPROTO_TCP);
    let p1 = tbl.lookup_or_insert(k1, 10, 0).unwrap().0.nat_port;
    let p2 = tbl.lookup_or_insert(k2, 10, 0).unwrap().0.nat_port;
    tbl.remove(&k1);
    tbl.remove(&k2);
    // Recycled ports are reissued in strict FIFO order (p1 before p2), not LIFO.
    let r1 = tbl.lookup_or_insert(k3, 20, 0).unwrap().0.nat_port;
    let r2 = tbl.lookup_or_insert(k4, 20, 0).unwrap().0.nat_port;
    assert_eq!(r1, p1);
    assert_eq!(r2, p2);

    // DNS response packet (QR=1) and QDCOUNT!=1 must not populate dns_qname.
    let mut engine = TunNatEngine::<64>::new([10, 0, 0, 2]);
    let mut dns_resp = build_dns_query_payload("secret.example");
    dns_resp[2] |= 0x80; // QR = 1 (response)
    let mut pkt = build_ipv4_udp([192, 168, 1, 5], [8, 8, 8, 8], 51000, 53, &dns_resp);
    let res = engine.process_outbound_ipv4(&mut pkt, 300, RouteAction::Proxy.as_u8()).unwrap();
    assert_eq!(res.dns_qname(), None);

    let mut dns_qd2 = build_dns_query_payload("two.example");
    dns_qd2[5] = 2; // QDCOUNT = 2
    let mut pkt2 = build_ipv4_udp([192, 168, 1, 5], [8, 8, 8, 8], 51001, 53, &dns_qd2);
    let res2 = engine.process_outbound_ipv4(&mut pkt2, 301, RouteAction::Proxy.as_u8()).unwrap();
    assert_eq!(res2.dns_qname(), None);
}
