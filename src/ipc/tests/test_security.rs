//! Security regression tests for JSON hardening, schema checks, handshake, and dispatch.

use std::io::Cursor;
use std::thread;

use crate::crypto::signatures::ed25519::Ed25519Secret;
use crate::ipc::commands::dispatch::{AuthenticatedDispatcher, CommandHandler};
use crate::ipc::commands::schema::{IpcCommand, IpcResponse, RedactedSubscription};
use crate::ipc::pipe::{IpcClient, MemoryPipeChannel};
use crate::ipc::wire::auth::{sign_ipc_frame_dir, IpcAuthToken};
use crate::ipc::wire::challenge::{client_handshake, server_handshake, HandshakeIdentity};
use crate::ipc::wire::codec::{read_frame, MAX_FRAME_LEN};
use crate::ipc::wire::json_mini::{
    parse_json, to_json_string, try_to_json_string, JsonVal, MAX_JSON_NODES,
};
use crate::ipc::IpcError;

#[test]
fn json_float_injection_and_malformed_numbers_rejected() {
    for bad in [
        "1.0,\"admin\":true", "NaN", "inf", "-inf", "1e999",
        "+1.0", "01.5", "1.", ".5", "1e", "1.0 ", "", "1-2",
    ] {
        let v = JsonVal::Float(bad.into());
        assert!(try_to_json_string(&v).is_err(), "accepted bad float {bad:?}");
        assert_eq!(to_json_string(&v), "null");
    }
    for ok in ["0.0", "0.2", "-1.5e2", "42", "-0"] {
        let v = JsonVal::Float(ok.into());
        assert_eq!(try_to_json_string(&v).unwrap(), ok);
    }
}

#[test]
fn json_duplicate_keys_unicode_nul_and_node_cap_rejected() {
    assert!(matches!(parse_json(r#"{"a":1,"a":2}"#), Err(IpcError::JsonSyntax(_))));
    assert!(matches!(parse_json(r#"{"x":{"k":1,"k":true}}"#), Err(IpcError::JsonSyntax(_))));
    assert!(matches!(parse_json(r#"{"s":"abc\u0000def"}"#), Err(IpcError::JsonSyntax(_))));
    assert!(matches!(parse_json(r#""\u0000""#), Err(IpcError::JsonSyntax(_))));

    let many = format!("[{}]", "0,".repeat(MAX_JSON_NODES) + "0");
    assert!(matches!(parse_json(&many), Err(IpcError::JsonSyntax(_))));
}

#[test]
fn schema_rejects_traversal_bidi_c1_empty_hwid_and_bad_host_port() {
    let bad_cmds = [
        r#"{"cmd":"connect","profile_id":"../evil","tun_mode":true}"#,
        r#"{"cmd":"connect","profile_id":"a/b","tun_mode":false}"#,
        r#"{"cmd":"connect","profile_id":"a\\b","tun_mode":false}"#,
        r#"{"cmd":"connect","profile_id":"c:stream","tun_mode":false}"#,
        "{\"cmd\":\"connect\",\"profile_id\":\"bad\u{202E}id\",\"tun_mode\":false}",
        "{\"cmd\":\"delete_profile\",\"profile_id\":\"bad\u{0085}id\"}",
        r#"{"cmd":"set_active_theme","theme_id":"../dark"}"#,
        r#"{"cmd":"set_active_theme","theme_id":"dark:x"}"#,
        r#"{"cmd":"import_sub","url":"https://ok.example/s","hwid":""}"#,
        r#"{"cmd":"set_system_proxy","host_port":"127.0.0.1:0"}"#,
        r#"{"cmd":"set_system_proxy","host_port":"127.0.0.1:65536"}"#,
        r#"{"cmd":"set_system_proxy","host_port":"127.0.0.1"}"#,
        r#"{"cmd":"set_system_proxy","host_port":"http://127.0.0.1:8080"}"#,
        r#"{"cmd":"set_system_proxy","host_port":"bad host:8080"}"#,
    ];
    for raw in bad_cmds {
        assert!(matches!(IpcCommand::from_json_bytes(raw.as_bytes()), Err(IpcError::InvalidSchema(_) | IpcError::JsonSyntax(_))), "accepted {raw:?}");
    }
    assert!(IpcCommand::from_json_bytes(br#"{"cmd":"set_system_proxy","host_port":"127.0.0.1:10808"}"#).is_ok());
    assert!(IpcCommand::from_json_bytes(br#"{"cmd":"set_system_proxy","host_port":"[::1]:10808"}"#).is_ok());
    assert!(IpcCommand::from_json_bytes(br#"{"cmd":"import_sub","url":"https://ok.example/s","hwid":null}"#).is_ok());
}

#[test]
fn subscription_url_schemes_restricted_and_direction_tags_distinct() {
    let base = |field: &str, url: &str| {
        let mut s = RedactedSubscription { tag: "t".into(), ..RedactedSubscription::default() };
        match field {
            "support_url" => s.support_url = Some(url.into()),
            "announce_url" => s.announce_url = Some(url.into()),
            "web_page_url" => s.web_page_url = Some(url.into()),
            "renew_url" => s.renew_url = Some(url.into()),
            _ => s.profile_icon_url = Some(url.into()),
        }
        IpcResponse::from_json_bytes(&IpcResponse::Subscriptions(vec![s]).to_json_bytes())
    };
    assert!(base("support_url", "tg://resolve?domain=sup").is_ok());
    assert!(base("announce_url", "tg://resolve?domain=news").is_err());
    for field in ["support_url", "announce_url", "web_page_url", "renew_url", "profile_icon_url"] {
        assert!(base(field, "https://safe.example/x").is_ok());
        for bad in ["javascript:alert(1)", "data:text/html,hi", "http://insecure.example"] {
            assert!(base(field, bad).is_err(), "{field} accepted {bad}");
        }
    }
    let key = [0x33u8; 32];
    assert_ne!(sign_ipc_frame_dir(&key, true, 1, b"x"), sign_ipc_frame_dir(&key, false, 1, b"x"));
}

#[test]
fn challenge_rejects_zero_and_equal_nonces() {
    let psk = IpcAuthToken([0x44u8; 32]);
    let (cli_sk, srv_sk) = (Ed25519Secret::from_seed(&[0x11u8; 32]), Ed25519Secret::from_seed(&[0x22u8; 32]));
    let (cli_pk, srv_pk) = (cli_sk.public_key(), srv_sk.public_key());
    let (mut c1, mut s1) = MemoryPipeChannel::pair();
    let cid = HandshakeIdentity { psk: &psk, local_sk: &cli_sk, peer_pk: &srv_pk };
    let sid = HandshakeIdentity { psk: &psk, local_sk: &srv_sk, peer_pk: &cli_pk };
    assert!(matches!(client_handshake(&mut c1, &cid, [0u8; 32]), Err(IpcError::ChallengeFailed(_))));
    assert!(matches!(server_handshake(&mut s1, &sid, [0u8; 32]), Err(IpcError::ChallengeFailed(_))));
    let (mut c2, mut s2) = MemoryPipeChannel::pair();
    let psk_s = psk.clone();
    let t = thread::spawn(move || server_handshake(&mut s2, &HandshakeIdentity { psk: &psk_s, local_sk: &srv_sk, peer_pk: &cli_pk }, [0xAAu8; 32]));
    let cid2 = HandshakeIdentity { psk: &psk, local_sk: &cli_sk, peer_pk: &srv_pk };
    assert!(client_handshake(&mut c2, &cid2, [0xAAu8; 32]).is_err());
    assert!(matches!(t.join().unwrap(), Err(IpcError::ChallengeFailed(_))));
    let (mut c3, mut s3) = MemoryPipeChannel::pair();
    let mut fake_srv = [0u8; 128];
    fake_srv[..32].copy_from_slice(&[0xAAu8; 32]);
    crate::ipc::wire::codec::write_frame(&mut s3, &fake_srv).unwrap();
    assert!(matches!(client_handshake(&mut c3, &cid2, [0xAAu8; 32]), Err(IpcError::ChallengeFailed(_))));
}

#[test]
fn serve_loop_recovers_on_invalid_schema_and_chunked_read_handles_truncation() {
    struct PingOnly;
    impl CommandHandler for PingOnly {
        fn handle(&mut self, cmd: IpcCommand) -> IpcResponse {
            match cmd {
                IpcCommand::Ping => IpcResponse::Pong,
                _ => IpcResponse::Ok { message: "bye".into() },
            }
        }
    }
    let token = IpcAuthToken([0x66u8; 32]);
    let (cli_end, mut srv_end) = MemoryPipeChannel::pair();
    let mut disp = AuthenticatedDispatcher::new(token.clone());
    let srv = thread::spawn(move || disp.serve_loop(&mut srv_end, &mut PingOnly));
    let mut cli = IpcClient::connect_memory(cli_end, token);
    let err_raw = cli.exchange_authenticated(br#"{"cmd":"connect","profile_id":"../x","tun_mode":true}"#).unwrap();
    assert!(matches!(IpcResponse::from_json_bytes(&err_raw).unwrap(), IpcResponse::Error { code: 400, .. }));
    assert_eq!(cli.call(&IpcCommand::Ping).unwrap(), IpcResponse::Pong);
    assert!(matches!(cli.call(&IpcCommand::Shutdown).unwrap(), IpcResponse::Ok { .. }));
    assert!(srv.join().unwrap().is_ok());

    let mut truncated = Vec::new();
    truncated.extend_from_slice(&(MAX_FRAME_LEN as u32).to_be_bytes());
    truncated.extend_from_slice(&[0xAB; 16]);
    assert_eq!(read_frame(&mut Cursor::new(truncated)), Err(IpcError::UnexpectedEof));
}