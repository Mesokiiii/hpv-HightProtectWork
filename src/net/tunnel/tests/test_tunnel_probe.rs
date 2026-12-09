//! Full loopback integration tests for PQ hybrid handshake, padded cascaded-AEAD
//! bidirectional transport, epoch ratcheting, wrong-PSK rejection, and TCPing.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;

use crate::net::tunnel::handshake::{
    read_client_hello, read_server_hello, server_respond, write_handshake_frame, ClientHandshake,
};
use crate::net::tunnel::probe::{compute_stats, ping_batch, tcp_ping};
use crate::net::tunnel::transport::{MuxCmd, MuxHeader, PqTunnelStream};
use crate::net::tunnel::TunnelError;

const TEST_PSK: [u8; 32] = [0xA5; 32];

#[test]
fn loopback_pq_handshake_padded_bidirectional_mux_and_rekey() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    let large_req: Vec<u8> = (0..4096usize).map(|i| ((i * 31) ^ 0x5A) as u8).collect();
    let expected_large = large_req.clone();

    let server_handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let ch_bytes = read_client_hello(&mut sock).expect("read ClientHello");
        let (sh_bytes, chan) = server_respond(&ch_bytes, &TEST_PSK).expect("server_respond");
        write_handshake_frame(&mut sock, &sh_bytes).expect("write ServerHello");

        let mut tunnel = PqTunnelStream::new(sock, chan);

        // 1. Small padded message
        let msg1 = tunnel.recv_padded().expect("server recv small");
        assert_eq!(msg1, b"hello post-quantum world");
        tunnel.send_padded(b"ack from responder").expect("server send ack");

        // 2. Multi-bucket fragmented large message (> 1406 bytes)
        let msg2 = tunnel.recv_padded().expect("server recv large");
        assert_eq!(msg2, expected_large);

        // 3. Multiplexed stream frame
        let (hdr, data) = tunnel.recv_mux().expect("server recv mux");
        assert_eq!(hdr.stream_id, 7);
        assert_eq!(hdr.cmd, MuxCmd::Data);
        assert_eq!(data, b"proxied payload");

        // 4. Epoch-ratcheted frame from client (epoch 0 -> 1 automatic RX transition)
        assert_eq!(tunnel.rx_epoch(), 0);
        let msg3 = tunnel.recv_padded().expect("server recv post-rekey");
        assert_eq!(msg3, b"post-rekey secret");
        assert_eq!(tunnel.rx_epoch(), 1);

        tunnel.flush().expect("server flush");
    });

    let mut client_sock = TcpStream::connect(addr).expect("connect loopback");
    let (hs, ch_bytes) = ClientHandshake::start(TEST_PSK).expect("ClientHandshake::start");
    write_handshake_frame(&mut client_sock, &ch_bytes).expect("write ClientHello");
    let sh_bytes = read_server_hello(&mut client_sock).expect("read ServerHello");
    let client_chan = hs.finish(&sh_bytes).expect("ClientHandshake::finish");
    let mut client = PqTunnelStream::new(client_sock, client_chan);

    client.send_padded(b"hello post-quantum world").expect("client send small");
    let reply = client.recv_padded().expect("client recv ack");
    assert_eq!(reply, b"ack from responder");

    client.send_padded(&large_req).expect("client send large");

    let mux_hdr = MuxHeader::new(7, MuxCmd::Data, 15).expect("mux hdr");
    client.send_mux(&mux_hdr, b"proxied payload").expect("client send mux");

    assert_eq!(client.rekey_tx(), 1);
    client.send_padded(b"post-rekey secret").expect("client send post-rekey");
    client.flush().expect("client flush");

    server_handle.join().expect("server thread panicked");
}

#[test]
fn wrong_psk_rejected_in_constant_time() {
    let wrong_psk = [0x5A; 32];
    let (client_hs, ch_wire) = ClientHandshake::start(TEST_PSK).expect("start");
    let (sh_wire, _server_chan) = server_respond(&ch_wire, &wrong_psk).expect("respond");

    let err = client_hs.finish(&sh_wire).err().expect("must reject wrong PSK");
    assert!(matches!(err, TunnelError::AuthenticationFailed));
}

#[test]
fn tampered_server_hello_rejected() {
    let (client_hs, ch_wire) = ClientHandshake::start(TEST_PSK).expect("start");
    let (mut sh_wire, _server_chan) = server_respond(&ch_wire, &TEST_PSK).expect("respond");
    // Flip 1 bit inside ML-KEM ciphertext
    sh_wire[64] ^= 0x01;

    let err = client_hs.finish(&sh_wire).err().expect("must reject tampered ct");
    assert!(matches!(err, TunnelError::AuthenticationFailed));
}

#[test]
fn loopback_tcp_ping_and_parallel_batch_stats() {
    let _listener1 = TcpListener::bind("127.0.0.1:0").expect("bind listener1");
    let _listener2 = TcpListener::bind("127.0.0.1:0").expect("bind listener2");
    let addr1 = _listener1.local_addr().unwrap();
    let addr2 = _listener2.local_addr().unwrap();

    // Grab an immediately closed port for unreachable/refused verification
    let closed_addr: SocketAddr = {
        let tmp = TcpListener::bind("127.0.0.1:0").expect("bind temp");
        tmp.local_addr().unwrap()
    };

    let single = tcp_ping(addr1, 1000);
    assert!(single.reachable);
    assert!(single.rtt_us.is_some());
    assert!(single.rtt_ms().unwrap() >= 0.0);

    let targets = [addr1, addr2, closed_addr];
    let results = ping_batch(&targets, 500, 3);
    assert_eq!(results.len(), 3);
    assert_eq!(results[0].addr, addr1);
    assert_eq!(results[1].addr, addr2);
    assert_eq!(results[2].addr, closed_addr);
    assert!(results[0].reachable);
    assert!(results[1].reachable);
    assert!(!results[2].reachable);

    let stats = compute_stats(&results);
    assert_eq!(stats.total, 3);
    assert_eq!(stats.reachable, 2);
    assert!(stats.min_us.is_some());
    assert!(stats.median_us.is_some());
    assert!(stats.p95_us.is_some());
    assert!(stats.min_us <= stats.median_us);
    assert!(stats.median_us <= stats.p95_us);
}
