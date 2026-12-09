//! Edge-case tests: RFC 1929 auth, HTTP CONNECT loopback, DPI TCP write, plain HTTP proxy.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;

use crate::net::proxy::dpi::{
    find_sni_offset, plan_fragments, write_with_dpi_bypass, FragmentPolicy,
};
use crate::net::proxy::http::{
    handle_http_connect, parse_http_request, HttpMethod, HTTP_200_ESTABLISHED,
};
use crate::net::proxy::socks5::proto::{
    ATYP_IPV4, CMD_CONNECT, METHOD_USER_PASS, REP_SUCCEEDED, SOCKS5_VER,
};
use crate::net::proxy::socks5::{accept_socks5_with_auth, Socks5Credentials};
use crate::net::proxy::tests::build_tls_client_hello;
use crate::net::proxy::{ProxyError, TargetAddr};

#[test]
fn socks5_rfc1929_auth_success_and_reject() {
    let creds = Socks5Credentials::new("hpw_user", "pQ#Secret99").unwrap();
    assert!(creds.verify(b"hpw_user", b"pQ#Secret99"));
    assert!(!creds.verify(b"hpw_user", b"wrong"));
    assert!(!creds.verify(b"other", b"pQ#Secret99"));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let c = Socks5Credentials::new("alice", "s3cr3t").unwrap();
        let (mut s1, _) = listener.accept().unwrap();
        let t1 = accept_socks5_with_auth(&mut s1, Some(&c)).unwrap();
        let (mut s2, _) = listener.accept().unwrap();
        let e2 = accept_socks5_with_auth(&mut s2, Some(&c)).unwrap_err();
        (t1, e2)
    });

    // Connection 1: valid credentials
    let mut c1 = TcpStream::connect(addr).unwrap();
    c1.write_all(&[SOCKS5_VER, 1, METHOD_USER_PASS]).unwrap();
    let mut sel = [0u8; 2];
    c1.read_exact(&mut sel).unwrap();
    assert_eq!(sel, [SOCKS5_VER, METHOD_USER_PASS]);
    c1.write_all(b"\x01\x05alice\x06s3cr3t").unwrap();
    let mut ares = [0u8; 2];
    c1.read_exact(&mut ares).unwrap();
    assert_eq!(ares, [0x01, 0x00]);
    c1.write_all(&[SOCKS5_VER, CMD_CONNECT, 0, ATYP_IPV4, 1, 1, 1, 1, 0, 80]).unwrap();
    let mut rep = [0u8; 10];
    c1.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], REP_SUCCEEDED);

    // Connection 2: wrong password
    let mut c2 = TcpStream::connect(addr).unwrap();
    c2.write_all(&[SOCKS5_VER, 1, METHOD_USER_PASS]).unwrap();
    c2.read_exact(&mut sel).unwrap();
    c2.write_all(b"\x01\x05alice\x06badpwd").unwrap();
    c2.read_exact(&mut ares).unwrap();
    assert_eq!(ares, [0x01, 0x01]);

    let (t1, e2) = srv.join().unwrap();
    assert_eq!(t1, TargetAddr::Ipv4([1, 1, 1, 1], 80));
    assert!(matches!(e2, ProxyError::AuthFailed));
}

#[test]
fn http_connect_loopback_preserves_pipelined_tls_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let target = handle_http_connect(&mut s).unwrap();
        let mut tail = [0u8; 5];
        s.read_exact(&mut tail).unwrap();
        (target, tail)
    });

    let mut cli = TcpStream::connect(addr).unwrap();
    // Send CONNECT request + 5 pipelined bytes in one write!
    cli.write_all(b"CONNECT tunnel.example.org:443 HTTP/1.1\r\nHost: tunnel.example.org:443\r\n\r\nHELLO")
        .unwrap();
    let mut resp = [0u8; 39];
    cli.read_exact(&mut resp).unwrap();
    assert_eq!(&resp, HTTP_200_ESTABLISHED);

    let (target, tail) = srv.join().unwrap();
    assert_eq!(target, TargetAddr::Domain("tunnel.example.org".to_owned(), 443));
    assert_eq!(&tail, b"HELLO");
}

#[test]
fn plain_http_proxy_and_dpi_tcp_bypass_roundtrip() {
    let p = parse_http_request(b"GET http://example.org:8080/v1/ping?ok=1 HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(p.method, HttpMethod::Get);
    assert_eq!(p.target, TargetAddr::Domain("example.org".to_owned(), 8080));
    assert_eq!(p.path, b"/v1/ping?ok=1");

    // Non-TLS traffic passes through unmodified
    let mut non_tls = Vec::new();
    plan_fragments(b"GET / HTTP/1.1\r\n\r\n", &FragmentPolicy::default(), &mut non_tls);
    assert_eq!(non_tls.len(), 1);
    assert_eq!(non_tls[0], b"GET / HTTP/1.1\r\n\r\n");
    assert_eq!(find_sni_offset(b"not tls at all"), None);

    // Loopback DPI bypass TCP write & full TLS record reassembly
    let hello = build_tls_client_hello("bypass.internal.test");
    let policy = FragmentPolicy { split_pos: 3, split_at_sni: true, chunk_min: 12, chunk_max: 32, delay_us: 0 };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let rx_th = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut wire = Vec::new();
        s.read_to_end(&mut wire).unwrap();
        wire
    });

    let mut tx = TcpStream::connect(addr).unwrap();
    let written = write_with_dpi_bypass(&mut tx, &hello, &policy).unwrap();
    tx.shutdown(Shutdown::Write).unwrap();

    let wire = rx_th.join().unwrap();
    assert_eq!(wire.len(), written);
    assert!(wire.len() > hello.len(), "multiple TLS records add 5B headers");

    // Walk wire bytes as consecutive TLS records and verify exact payload equality
    let (mut off, mut count, mut payload) = (0usize, 0usize, Vec::new());
    while off < wire.len() {
        assert_eq!(wire[off], 0x16);
        let rlen = u16::from_be_bytes([wire[off + 3], wire[off + 4]]) as usize;
        payload.extend_from_slice(&wire[off + 5..off + 5 + rlen]);
        off += 5 + rlen;
        count += 1;
    }
    assert!(count >= 3);
    assert_eq!(payload, &hello[5..]);
}
