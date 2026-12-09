//! Wire framing, depth-bounded JSON, KMAC256 auth, and mutual handshake tests.

use std::io::Cursor;
use std::thread;

use crate::crypto::signatures::ed25519::Ed25519Secret;
use crate::ipc::pipe::MemoryPipeChannel;
use crate::ipc::wire::auth::{
    open_ipc_frame, seal_ipc_frame, sign_ipc_frame, verify_ipc_frame, IpcAuthToken,
};
use crate::ipc::wire::challenge::{client_handshake, server_handshake, HandshakeIdentity};
use crate::ipc::wire::codec::{
    decode_frame, encode_frame, read_frame, write_frame, MAX_FRAME_LEN,
};
use crate::ipc::wire::json_mini::{
    parse_json, to_json_string, try_to_json_string, JsonVal, MAX_JSON_DEPTH,
};
use crate::ipc::IpcError;

#[test]
fn frame_codec_enforces_length_bounds() {
    assert_eq!(encode_frame(&[]), Err(IpcError::FrameEmpty));

    let too_big = vec![0xAB; MAX_FRAME_LEN + 1];
    assert_eq!(
        encode_frame(&too_big),
        Err(IpcError::FrameTooLarge { len: MAX_FRAME_LEN + 1, max: MAX_FRAME_LEN })
    );

    let mut zero_hdr = Cursor::new(0u32.to_be_bytes());
    assert_eq!(read_frame(&mut zero_hdr), Err(IpcError::FrameEmpty));

    let mut huge_hdr = Cursor::new(((MAX_FRAME_LEN + 1) as u32).to_be_bytes());
    assert_eq!(
        read_frame(&mut huge_hdr),
        Err(IpcError::FrameTooLarge { len: MAX_FRAME_LEN + 1, max: MAX_FRAME_LEN })
    );

    let mut wire = Vec::new();
    write_frame(&mut wire, b"hello-ipc").unwrap();
    let (body, rest) = decode_frame(&wire).unwrap();
    assert_eq!(body, b"hello-ipc");
    assert!(rest.is_empty());
    assert_eq!(read_frame(&mut Cursor::new(wire)).unwrap(), b"hello-ipc");
}

#[test]
fn json_roundtrip_and_depth_cap_dos_defense() {
    let val = JsonVal::Object(vec![
        ("null".into(), JsonVal::Null),
        ("ok".into(), JsonVal::Bool(true)),
        ("neg".into(), JsonVal::Int(-42)),
        ("esc".into(), JsonVal::Str("line1\n\"quoted\"\\tab\t".into())),
        ("arr".into(), JsonVal::Array(vec![JsonVal::Int(1), JsonVal::Bool(false)])),
    ]);
    let s = to_json_string(&val);
    assert_eq!(parse_json(&s).unwrap(), val);

    // Exactly MAX_JSON_DEPTH (32) nested arrays must parse cleanly.
    let ok_deep = format!("{}{}", "[".repeat(MAX_JSON_DEPTH), "]".repeat(MAX_JSON_DEPTH));
    let parsed_ok = parse_json(&ok_deep).unwrap();
    assert_eq!(try_to_json_string(&parsed_ok).unwrap(), ok_deep);

    // Depth 33 must be rejected immediately to block stack-overflow DoS.
    let too_deep = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert_eq!(
        parse_json(&too_deep),
        Err(IpcError::JsonDepthExceeded { max: MAX_JSON_DEPTH })
    );

    assert!(matches!(parse_json("123 trailing"), Err(IpcError::JsonSyntax(_))));
}

#[test]
fn kmac256_auth_and_anti_replay_defense() {
    let key = IpcAuthToken([0x42u8; 32]);
    let body = br#"{"cmd":"ping"}"#;
    let tag = sign_ipc_frame(key.as_bytes(), 1, body);
    assert!(verify_ipc_frame(key.as_bytes(), 1, 1, body, &tag).is_ok());

    // Tampered tag fails in constant time.
    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    assert_eq!(
        verify_ipc_frame(key.as_bytes(), 1, 1, body, &bad_tag),
        Err(IpcError::AuthFailed)
    );

    // Sealed frame opens once, then replay is strictly rejected.
    let mut min_seq = 1u64;
    let f1 = seal_ipc_frame(key.as_bytes(), 1, body).unwrap();
    assert_eq!(open_ipc_frame(key.as_bytes(), &mut min_seq, &f1).unwrap(), (1, body.as_slice()));
    assert_eq!(min_seq, 2);
    assert_eq!(
        open_ipc_frame(key.as_bytes(), &mut min_seq, &f1),
        Err(IpcError::ReplayDetected { seq: 1, min_expected: 2 })
    );

    // Forged frame with huge seq MUST NOT poison `min_seq`.
    let mut forged = seal_ipc_frame(key.as_bytes(), 999_999, body).unwrap();
    forged[12] ^= 0xFF;
    assert_eq!(open_ipc_frame(key.as_bytes(), &mut min_seq, &forged), Err(IpcError::AuthFailed));
    assert_eq!(min_seq, 2);
}

#[test]
fn mutual_kmac256_ed25519_handshake_derives_matching_key() {
    let psk = IpcAuthToken([0x7Au8; 32]);
    let cli_sk = Ed25519Secret::from_seed(&[0x11u8; 32]);
    let srv_sk = Ed25519Secret::from_seed(&[0x22u8; 32]);
    let cli_pk = cli_sk.public_key();
    let srv_pk = srv_sk.public_key();

    let (mut c_end, mut s_end) = MemoryPipeChannel::pair();
    let psk_srv = psk.clone();
    let srv_handle = thread::spawn(move || {
        let id = HandshakeIdentity { psk: &psk_srv, local_sk: &srv_sk, peer_pk: &cli_pk };
        server_handshake(&mut s_end, &id, [0xBBu8; 32]).unwrap()
    });

    let cli_id = HandshakeIdentity { psk: &psk, local_sk: &cli_sk, peer_pk: &srv_pk };
    let cli_sess = client_handshake(&mut c_end, &cli_id, [0xAAu8; 32]).unwrap();
    let srv_sess = srv_handle.join().unwrap();

    assert_eq!(cli_sess.as_bytes(), srv_sess.as_bytes());
    assert_ne!(cli_sess.as_bytes(), psk.as_bytes());
}
