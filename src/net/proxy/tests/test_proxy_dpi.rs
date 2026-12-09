//! Core tests: RFC 1928 SOCKS5, HTTP CONNECT, TLS SNI, DPI fragmentation, loopback relay.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::thread;

use crate::net::proxy::dpi::{extract_sni, find_sni_offset, plan_fragments, FragmentPolicy};
use crate::net::proxy::http::{parse_http_request, HttpMethod};
use crate::net::proxy::socks5::proto::{
    encode_reply, parse_connect_request, parse_greeting, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6,
    CMD_CONNECT, METHOD_NO_AUTH, METHOD_USER_PASS, REP_SUCCEEDED, SOCKS5_VER,
};
use crate::net::proxy::socks5::{accept_socks5, relay_bidirectional};
use crate::net::proxy::tests::{build_tls_client_hello, reassemble_tls_records};
use crate::net::proxy::TargetAddr;

#[test]
fn socks5_parse_and_encode_ipv4_domain_ipv6() {
    let methods = parse_greeting(&[SOCKS5_VER, 2, METHOD_NO_AUTH, METHOD_USER_PASS]).unwrap();
    assert_eq!(methods, &[METHOD_NO_AUTH, METHOD_USER_PASS]);

    let req4 = [SOCKS5_VER, CMD_CONNECT, 0, ATYP_IPV4, 93, 184, 216, 34, 0x01, 0xBB];
    let t4 = parse_connect_request(&req4).unwrap();
    assert_eq!(t4, TargetAddr::Ipv4([93, 184, 216, 34], 443));

    let mut req_d = vec![SOCKS5_VER, CMD_CONNECT, 0, ATYP_DOMAIN, 11];
    req_d.extend_from_slice(b"example.com");
    req_d.extend_from_slice(&443u16.to_be_bytes());
    let td = parse_connect_request(&req_d).unwrap();
    assert_eq!(td, TargetAddr::Domain("example.com".to_owned(), 443));

    let ip6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut req6 = vec![SOCKS5_VER, CMD_CONNECT, 0, ATYP_IPV6];
    req6.extend_from_slice(&ip6);
    req6.extend_from_slice(&8443u16.to_be_bytes());
    let t6 = parse_connect_request(&req6).unwrap();
    assert_eq!(t6, TargetAddr::Ipv6(ip6, 8443));

    let mut out = [0u8; 64];
    let n4 = encode_reply(REP_SUCCEEDED, &t4, &mut out).unwrap();
    assert_eq!(&out[..n4], &[5, 0, 0, 1, 93, 184, 216, 34, 0x01, 0xBB]);
    assert_eq!(encode_reply(REP_SUCCEEDED, &td, &mut out).unwrap(), 18);
    assert_eq!(&out[5..16], b"example.com");
    assert_eq!(encode_reply(REP_SUCCEEDED, &t6, &mut out).unwrap(), 22);
    assert_eq!(&out[4..20], &ip6);
}

#[test]
fn http_connect_parser_extracts_domain_ipv4_ipv6() {
    let raw = b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n";
    let req = parse_http_request(raw).unwrap();
    assert_eq!(req.method, HttpMethod::Connect);
    assert_eq!(req.target, TargetAddr::Domain("api.github.com".to_owned(), 443));
    assert_eq!(req.version, b"HTTP/1.1");
    assert_eq!(req.head_len, raw.len());

    let req6 = parse_http_request(b"CONNECT [2001:db8::42]:8443 HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(req6.method, HttpMethod::Connect);
    assert_eq!(req6.target.port(), 8443);
}

#[test]
fn tls_client_hello_sni_extraction_and_fragment_reassembly() {
    let sni = "secure.cloudflare-dns.com";
    let hello = build_tls_client_hello(sni);
    let (start, end) = find_sni_offset(&hello).expect("SNI must be found");
    assert_eq!(&hello[start..end], sni.as_bytes());
    assert_eq!(extract_sni(&hello), Some(sni));

    let policy = FragmentPolicy {
        split_pos: 2,
        split_at_sni: true,
        chunk_min: 16,
        chunk_max: 48,
        delay_us: 0,
    };
    let (mut frags_a, mut frags_b) = (Vec::new(), Vec::new());
    plan_fragments(&hello, &policy, &mut frags_a);
    plan_fragments(&hello, &policy, &mut frags_b);
    assert_eq!(frags_a, frags_b, "planner must be strictly deterministic");
    assert!(frags_a.len() >= 3, "must produce multiple TLS fragments");

    for frag in &frags_a {
        assert!(
            !frag.windows(sni.len()).any(|w| w == sni.as_bytes()),
            "SNI hostname must be straddled across fragments"
        );
    }
    let (reassembled, ver) = reassemble_tls_records(&frags_a);
    assert_eq!(ver, [hello[1], hello[2]]);
    assert_eq!(reassembled, &hello[5..]);
}

#[test]
fn loopback_socks5_accept_and_bidirectional_relay() {
    let echo_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo_l.local_addr().unwrap();
    let echo_th = thread::spawn(move || {
        let (mut s, _) = echo_l.accept().unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        s.write_all(&buf).unwrap();
        let _ = s.shutdown(Shutdown::Write);
    });

    let proxy_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy_l.local_addr().unwrap();
    let proxy_th = thread::spawn(move || {
        let (mut cli, _) = proxy_l.accept().unwrap();
        let dst = accept_socks5(&mut cli).unwrap().to_socket_addr().unwrap();
        let mut up = TcpStream::connect(dst).unwrap();
        relay_bidirectional(&mut cli, &mut up).unwrap()
    });

    let mut cli = TcpStream::connect(proxy_addr).unwrap();
    cli.write_all(&[SOCKS5_VER, 1, METHOD_NO_AUTH]).unwrap();
    let mut m_resp = [0u8; 2];
    cli.read_exact(&mut m_resp).unwrap();
    assert_eq!(m_resp, [SOCKS5_VER, METHOD_NO_AUTH]);

    let SocketAddr::V4(v4) = echo_addr else { unreachable!() };
    let (ip, port) = (v4.ip().octets(), v4.port().to_be_bytes());
    cli.write_all(&[SOCKS5_VER, CMD_CONNECT, 0, ATYP_IPV4, ip[0], ip[1], ip[2], ip[3], port[0], port[1]]).unwrap();
    let mut rep = [0u8; 10];
    cli.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], REP_SUCCEEDED);

    let payload: Vec<u8> = (0..32_768usize).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
    cli.write_all(&payload).unwrap();
    cli.shutdown(Shutdown::Write).unwrap();

    let mut echoed = Vec::new();
    cli.read_to_end(&mut echoed).unwrap();
    assert_eq!(echoed, payload);

    let (tx, rx) = proxy_th.join().unwrap();
    echo_th.join().unwrap();
    assert_eq!((tx, rx), (payload.len() as u64, payload.len() as u64));
}
