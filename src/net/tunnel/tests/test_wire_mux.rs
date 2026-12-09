//! Unit tests for handshake wire codecs and binary stream multiplexer framing.

use crate::net::tunnel::handshake::frame::{
    read_client_hello, read_server_hello, write_handshake_frame,
};
use crate::net::tunnel::handshake::wire::{
    ClientHello, ServerHello, CLIENT_HELLO_WIRE_LEN, MLKEM1024_CT_LEN, MLKEM1024_EK_LEN,
    SERVER_HELLO_WIRE_LEN,
};
use crate::net::tunnel::transport::mux::{MuxCmd, MuxHeader, MUX_HEADER_LEN};
use crate::net::tunnel::TunnelError;

#[test]
fn client_hello_roundtrip_and_strict_validation() {
    let ch = ClientHello {
        client_x25519_pk: [0x11; 32],
        client_mlkem1024_ek: [0x22; MLKEM1024_EK_LEN],
        client_nonce: [0x33; 32],
    };
    let wire = ch.encode();
    assert_eq!(wire.len(), CLIENT_HELLO_WIRE_LEN);

    let decoded = ClientHello::decode(&wire).expect("valid ClientHello");
    assert_eq!(decoded.client_x25519_pk, ch.client_x25519_pk);
    assert_eq!(decoded.client_mlkem1024_ek, ch.client_mlkem1024_ek);
    assert_eq!(decoded.client_nonce, ch.client_nonce);

    // Bad magic rejected
    let mut bad_magic = wire.clone();
    bad_magic[2] = b'X';
    assert!(matches!(ClientHello::decode(&bad_magic), Err(TunnelError::InvalidMagic)));

    // Unsupported version rejected
    let mut bad_ver = wire.clone();
    bad_ver[6] = 9;
    assert!(matches!(
        ClientHello::decode(&bad_ver),
        Err(TunnelError::UnsupportedVersion(9))
    ));

    // Truncated / extra byte rejected
    assert!(matches!(
        ClientHello::decode(&wire[..wire.len() - 1]),
        Err(TunnelError::InvalidLength { .. })
    ));
    let mut extra = wire.clone();
    extra.push(0);
    assert!(matches!(
        ClientHello::decode(&extra),
        Err(TunnelError::InvalidLength { .. })
    ));

    // Stream frame roundtrip
    let mut pipe = Vec::new();
    write_handshake_frame(&mut pipe, &wire).unwrap();
    let read_back = read_client_hello(&mut pipe.as_slice()).unwrap();
    assert_eq!(read_back, wire);
}

#[test]
fn server_hello_roundtrip_and_strict_validation() {
    let sh = ServerHello {
        server_x25519_pk: [0x44; 32],
        mlkem1024_ct: [0x55; MLKEM1024_CT_LEN],
        server_nonce: [0x66; 32],
        confirm_mac: [0x77; 32],
    };
    let wire = sh.encode();
    assert_eq!(wire.len(), SERVER_HELLO_WIRE_LEN);

    let decoded = ServerHello::decode(&wire).expect("valid ServerHello");
    assert_eq!(decoded.server_x25519_pk, sh.server_x25519_pk);
    assert_eq!(decoded.mlkem1024_ct, sh.mlkem1024_ct);
    assert_eq!(decoded.server_nonce, sh.server_nonce);
    assert_eq!(decoded.confirm_mac, sh.confirm_mac);

    let mut bad_len_prefix = wire.clone();
    bad_len_prefix[0] = 0;
    bad_len_prefix[1] = 10;
    assert!(matches!(
        ServerHello::decode(&bad_len_prefix),
        Err(TunnelError::InvalidLength { .. })
    ));

    let mut pipe = Vec::new();
    write_handshake_frame(&mut pipe, &wire).unwrap();
    let read_back = read_server_hello(&mut pipe.as_slice()).unwrap();
    assert_eq!(read_back, wire);
}

#[test]
fn mux_header_and_frame_roundtrip() {
    let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let hdr = MuxHeader::new(42, MuxCmd::Data, payload.len() as u16).unwrap();
    let mut frame = Vec::new();
    hdr.encode_frame(payload, &mut frame).unwrap();
    assert_eq!(frame.len(), MUX_HEADER_LEN + payload.len());

    let (dec_hdr, dec_payload) = MuxHeader::decode_frame(&frame).unwrap();
    assert_eq!(dec_hdr, hdr);
    assert_eq!(dec_payload, payload);

    // KeepAlive invariants
    let ka = MuxHeader::keep_alive();
    let mut ka_frame = Vec::new();
    ka.encode_frame(&[], &mut ka_frame).unwrap();
    let (dec_ka, dec_empty) = MuxHeader::decode_frame(&ka_frame).unwrap();
    assert_eq!(dec_ka, ka);
    assert!(dec_empty.is_empty());

    // Invalid combinations rejected
    assert!(MuxHeader::new(0, MuxCmd::Open, 0).is_err());
    assert!(MuxHeader::new(1, MuxCmd::KeepAlive, 0).is_err());
    assert!(MuxHeader::new(0, MuxCmd::KeepAlive, 4).is_err());
}
