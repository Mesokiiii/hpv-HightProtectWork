//! Tests for Wintun safe DLL fallback, `LoopbackTun`, `PacketBuf`, and `RoutingEngine` hook.

use super::helpers::{build_dns_query_payload, build_ipv4_udp};
use crate::net::tun::{LoopbackTun, TunError, TunNatEngine, WintunLib};
use crate::routing::{RouteAction, RoutingEngine};
use crate::runtime::pool::PacketBuf;

#[test]
fn wintun_missing_dll_fails_safely_without_crashing() {
    let res = WintunLib::load_from_path("__nonexistent_wintun_test_99999.dll");
    assert!(matches!(res, Err(TunError::DllNotFound)));
}

#[test]
fn loopback_tun_single_and_full_duplex_pair_and_packet_buf() {
    let single = LoopbackTun::new();
    let mut dst = [0u8; 64];
    assert_eq!(single.recv_packet(&mut dst), Err(TunError::WouldBlock));
    assert_eq!(single.send_packet(&[]), Err(TunError::PacketTooLarge(0)));

    single.send_packet(b"ipv4-frame-1").unwrap();
    assert_eq!(single.pending_rx(), 1);
    let mut tiny = [0u8; 4];
    assert_eq!(
        single.recv_packet(&mut tiny),
        Err(TunError::BufferTooSmall { required: 12, provided: 4 })
    );
    let n = single.recv_packet(&mut dst).unwrap();
    assert_eq!(&dst[..n], b"ipv4-frame-1");
    assert_eq!(single.pending_rx(), 0);

    // Full-duplex pair with `BufferPool`'s `PacketBuf`.
    let (a, b) = LoopbackTun::pair();
    let mut tx_buf = PacketBuf::new();
    tx_buf.copy_from_slice(b"tun-duplex-a-to-b");
    a.send_buf(&tx_buf).unwrap();
    assert_eq!(a.pending_rx(), 0);
    assert_eq!(b.pending_rx(), 1);

    let mut rx_buf = PacketBuf::new();
    let got = b.recv_into_buf(&mut rx_buf).unwrap();
    assert_eq!(got, 17);
    assert_eq!(rx_buf.as_slice(), b"tun-duplex-a-to-b");

    b.send_packet(b"reply-b-to-a").unwrap();
    let n2 = a.recv_packet(&mut dst).unwrap();
    assert_eq!(&dst[..n2], b"reply-b-to-a");
}

#[test]
fn tun_nat_engine_routed_dns_block_and_direct_lan() {
    let mut router = RoutingEngine::new();
    router.add_domain_suffix("ads.tracker.test", RouteAction::Block);
    router.add_cidr_v4([1, 1, 1, 1], 32, RouteAction::Direct);

    let mut engine = TunNatEngine::<64>::new([10, 0, 0, 2]);

    // Blocked domain query must NOT allocate a NAT slot.
    let q_block = build_dns_query_payload("sub.ads.tracker.test");
    let mut pkt_block = build_ipv4_udp([192, 168, 1, 10], [8, 8, 8, 8], 51000, 53, &q_block);
    let r_block = engine
        .process_outbound_ipv4_routed(&mut pkt_block, 100, &router, None)
        .unwrap();
    assert_eq!(r_block.action(), Some(RouteAction::Block));
    assert_eq!(r_block.dns_qname(), Some("sub.ads.tracker.test"));
    assert_eq!(r_block.nat_port, 0);
    assert_eq!(engine.table().len(), 0);

    // Direct CIDR target allocates a NAT slot tagged `RouteAction::Direct`.
    let mut pkt_direct = build_ipv4_udp([192, 168, 1, 10], [1, 1, 1, 1], 51001, 443, b"quic");
    let r_direct = engine
        .process_outbound_ipv4_routed(&mut pkt_direct, 200, &router, None)
        .unwrap();
    assert_eq!(r_direct.action(), Some(RouteAction::Direct));
    assert!(r_direct.is_new_flow);
    assert_eq!(engine.table().len(), 1);
}
