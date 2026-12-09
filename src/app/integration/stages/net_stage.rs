//! Integration self-test stage 2: Packet/SWAR + LoopbackTun/NAT + SOCKS5/DPI + PQ Tunnel + TCPing.

use std::net::{TcpListener, TcpStream};

use crate::app::integration::wiring::{run_stage, StageResult};
use crate::net::packet::checksum::{internet_checksum, incremental_update_u16};
use crate::net::packet::ip::Ipv4Packet;
use crate::net::proxy::dpi::{plan_fragments, FragmentPolicy};
use crate::net::proxy::socks5::{encode_reply, parse_connect_request};
use crate::net::proxy::TargetAddr;
use crate::net::tun::{LoopbackTun, TunNatEngine};
use crate::net::tunnel::probe::tcp_ping;
use crate::net::tunnel::transport::PqTunnelStream;

/// Runs all networking, NAT, proxy/DPI, and PQ loopback tunnel self-test stages.
pub fn run_all(out: &mut Vec<StageResult>) -> Result<(), String> {
    out.push(run_stage("11.Packet (SWAR+IPv4+RFC1624)", check_packet)?);
    out.push(run_stage("12.TUN/NAT (Loopback+O(1)NAT)", check_tun_nat)?);
    out.push(run_stage("13.Proxy/DPI (SOCKS5+SNI Frag)", check_proxy_dpi)?);
    out.push(run_stage("14.Tunnel (PQ Loopback+TCPing)", check_tunnel_and_ping)?);
    Ok(())
}

fn build_ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 32];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&32u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    let csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&12u16.to_be_bytes());
    pkt
}

fn check_packet() -> Result<String, String> {
    let pkt = build_ipv4_udp([10, 0, 0, 2], [1, 1, 1, 1], 50000, 53);
    let v4 = Ipv4Packet::parse(&pkt).map_err(|e| format!("{e:?}"))?;
    if !v4.verify_checksum() || v4.dst_ip() != [1, 1, 1, 1] {
        return Err("IPv4 parse or checksum verification failed".into());
    }
    let delta = incremental_update_u16(v4.checksum(), 0x4011, 0x3F11);
    if delta == v4.checksum() {
        return Err("RFC 1624 incremental update did not change sum".into());
    }
    Ok("Zero-copy IPv4 + SWAR RFC1071 + RFC1624 OK".into())
}

fn check_tun_nat() -> Result<String, String> {
    let tun = LoopbackTun::new();
    let mut pkt = build_ipv4_udp([10, 0, 0, 2], [1, 1, 1, 1], 50000, 53);
    tun.send_packet(&pkt).map_err(|e| e.to_string())?;
    let mut rx_buf = [0u8; 64];
    let n = tun.recv_packet(&mut rx_buf).map_err(|e| e.to_string())?;
    let mut nat: TunNatEngine<64> = TunNatEngine::new([10, 66, 0, 1]);
    let out = nat.process_outbound_ipv4(&mut pkt[..n], 1_000, 0).map_err(|e| e.to_string())?;
    let mut reply = build_ipv4_udp([1, 1, 1, 1], [10, 66, 0, 1], 53, out.nat_port);
    let back = nat
        .process_inbound_ipv4(&mut reply, 1_010)
        .map_err(|e| e.to_string())?
        .ok_or("NAT inbound lookup returned None")?;
    if back.orig_key.src_ip != u32::from_be_bytes([10, 0, 0, 2]) || back.orig_key.src_port != 50000 {
        return Err("NAT outbound/inbound symmetry failed".into());
    }
    Ok(format!("LoopbackTun + O(1) Robin-Hood NAT port={} OK", out.nat_port))
}

fn check_proxy_dpi() -> Result<String, String> {
    let req = [0x05u8, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB];
    let target = parse_connect_request(&req).map_err(|e| e.to_string())?;
    if target != TargetAddr::Ipv4([1, 1, 1, 1], 443) {
        return Err("SOCKS5 request parse mismatch".into());
    }
    let mut rep = [0u8; 32];
    let rlen = encode_reply(0x00, &target, &mut rep).map_err(|e| e.to_string())?;
    if rlen != 10 {
        return Err("SOCKS5 reply length mismatch".into());
    }
    let mut tls = vec![0x16u8, 0x03, 0x01, 0x00, 0x20];
    tls.extend_from_slice(&[0x01u8; 32]);
    let mut frags = Vec::new();
    plan_fragments(&tls, &FragmentPolicy::default(), &mut frags);
    if frags.len() < 2 {
        return Err("DPI TLS fragmenter produced < 2 records".into());
    }
    Ok(format!("SOCKS5 RFC1928 + DPI TLS split ({} frags) OK", frags.len()))
}

fn check_tunnel_and_ping() -> Result<String, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let psk = [0x7Au8; 32];

    let ping = tcp_ping(addr, 1_000);
    let _ = listener.accept();
    if !ping.reachable {
        return Err("loopback tcp_ping failed".into());
    }

    let srv = std::thread::spawn(move || -> Result<Vec<u8>, String> {
        let (sock, _) = listener.accept().map_err(|e| e.to_string())?;
        let mut s = PqTunnelStream::accept_handshake(sock, &psk).map_err(|e| e.to_string())?;
        let msg = s.recv_padded().map_err(|e| e.to_string())?;
        s.send_padded(b"pq-pong").map_err(|e| e.to_string())?;
        Ok(msg)
    });

    let cli_sock = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    let mut cli = PqTunnelStream::connect_handshake(cli_sock, psk).map_err(|e| e.to_string())?;
    cli.send_padded(b"pq-ping").map_err(|e| e.to_string())?;
    let reply = cli.recv_padded().map_err(|e| e.to_string())?;
    let got_on_srv = srv.join().map_err(|_| "server thread panicked")??;
    if got_on_srv != b"pq-ping" || reply != b"pq-pong" {
        return Err("PQ tunnel bidirectional echo mismatch".into());
    }
    Ok(format!("PQ Loopback Handshake+Echo + TCPing ({:.2}ms) OK", ping.rtt_ms().unwrap_or(0.0)))
}
