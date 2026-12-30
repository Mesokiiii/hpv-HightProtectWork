//! IPC v2 security & functional tests: exact binary allowlists, atomic `session.key`,
//! redacted profile/subscription roundtrips, daemon v2 dispatch, and concurrent burst workers.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::{path::PathBuf, sync::{Arc, Mutex}, thread};

use crate::app::daemon::{controller::DaemonController, service::DaemonService};
use crate::ipc::commands::{IpcCommand, IpcResponse, RedactedProfile, RedactedSubscription};
use crate::ipc::pipe::{path_policy::{AllowedPeerPolicy, DEFAULT_WIN_PEERS}, IpcClient, MemoryPipeChannel};
use crate::ipc::unix::peer_cred::{UnixPeerInfo, UnixPeerPolicy, DEFAULT_LINUX_PEERS};
use crate::ipc::wire::{auth::IpcAuthToken, session_key::{read_session_key, SessionKeyFile}};
use crate::protocol::{ProxyKind, ServerProfile, SubscriptionMeta};
use crate::storage::ProfileStore;

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("newhpw_ipcv2_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir); dir
}

#[test]
fn exact_sibling_allowlists_reject_rogue_binaries_in_same_dir() {
    let win = AllowedPeerPolicy::exact_siblings_in_dir(r"C:\Program Files\new_hpw", DEFAULT_WIN_PEERS).unwrap();
    for ok in [r"\\?\C:\Program Files\new_hpw\new_hpw.exe", r"C:\Program Files\new_hpw\HPW-TRAY.EXE", r"C:\Program Files\new_hpw\hpw-ui.exe"] { assert!(win.verify_path(ok).is_ok()); }
    assert!(win.verify_path(r"C:\Program Files\new_hpw\rogue.exe").is_err() && win.verify_path(r"C:\Program Files\new_hpw\hpw-tray.exe\evil.exe").is_err());
    assert!(AllowedPeerPolicy::exact_siblings_in_dir(r"C:\App", &["../evil.exe"]).is_err());
    let ux_dir = temp_test_dir("ux_allow");
    std::fs::create_dir_all(&ux_dir).unwrap();
    for name in DEFAULT_LINUX_PEERS { std::fs::write(ux_dir.join(name), b"").unwrap(); }
    let ux = UnixPeerPolicy::exact_siblings_in_dir(vec![1000, 0], &ux_dir, DEFAULT_LINUX_PEERS).unwrap();
    let ok = UnixPeerInfo { pid: 99, uid: 1000, gid: 1000, exe_path: Some(ux_dir.join("hpw-tray")) };
    assert!(ux.verify_peer(&ok).is_ok() && ux.verify_peer(&UnixPeerInfo { exe_path: Some(ux_dir.join("hpw-ui")), ..ok.clone() }).is_ok());
    assert!(ux.verify_peer(&UnixPeerInfo { exe_path: Some(ux_dir.join("rogue")), ..ok.clone() }).is_err());
    assert!(ux.verify_peer(&UnixPeerInfo { exe_path: Some(ux_dir.join("hpw-tray (deleted)")), ..ok.clone() }).is_err() && ux.verify_peer(&UnixPeerInfo { uid: 1001, ..ok }).is_err());
    let _ = std::fs::remove_dir_all(&ux_dir);
}

#[test]
fn session_key_atomic_handoff_and_zeroize_on_drop() {
    let (dir, secret) = (temp_test_dir("sesskey"), [0xA7u8; 32]);
    let key_file = SessionKeyFile::write_atomic(&dir, "v2-boot_01", &secret).unwrap();
    let key_path = key_file.path().to_path_buf();
    #[cfg(target_os = "linux")]
    assert_eq!(std::os::unix::fs::MetadataExt::mode(&std::fs::symlink_metadata(&key_path).unwrap()) & 0o777, 0o600);
    assert!(key_path.ends_with("hpwd-v2-boot_01.key") && read_session_key(&dir, "v2-boot_01").unwrap().as_bytes() == &secret);
    assert!(SessionKeyFile::write_atomic(&dir, "../escape", &secret).is_err());
    drop(key_file);
    assert!(!key_path.exists()); let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ipc_v2_schema_and_redacted_response_roundtrip() {
    let cmds = [
        IpcCommand::ListProfiles, IpcCommand::ListSubscriptions,
        IpcCommand::ImportUri { uri: "vless://11111111-1111-1111-1111-111111111111@vpn.test:443#DE".into() },
        IpcCommand::ImportSub { url: "https://sub.node-green.ru/TOK".into(), hwid: Some("hw-42".into()) },
        IpcCommand::ImportSub { url: "https://sub.node-green.ru/TOK".into(), hwid: None },
        IpcCommand::DeleteProfile { profile_id: "abc123".into() }, IpcCommand::NetHeal { dry_run: true },
        IpcCommand::ListThemes, IpcCommand::SetActiveTheme { theme_id: "obsidian-pq".into() }, IpcCommand::UpdateStatus,
    ];
    for c in &cmds { assert_eq!(IpcCommand::from_json_bytes(&c.to_json_bytes()).unwrap(), *c); }
    for bad in [&br#"{"cmd":"import_uri","uri":""}"#[..], br#"{"cmd":"import_uri","uri":"vless://a\nb"}"#, br#"{"cmd":"import_sub","url":"","hwid":null}"#, br#"{"cmd":"import_sub","url":"https://a\nb","hwid":null}"#, br#"{"cmd":"import_sub","url":"https://ok.example/s","hwid":"bad\nhw"}"#] {
        assert!(IpcCommand::from_json_bytes(bad).is_err());
    }
    assert!(IpcCommand::from_json_bytes(&IpcCommand::ImportUri { uri: format!("vless://{}", "a".repeat(8184)) }.to_json_bytes()).is_ok());
    assert!(IpcCommand::from_json_bytes(&IpcCommand::ImportUri { uri: format!("vless://{}", "a".repeat(8185)) }.to_json_bytes()).is_err());

    let sub = RedactedSubscription {
        tag: "green".into(), upload: 100, download: 200, total: 9000, expire: 1_900_000_000, profile_title: Some("Node Green".into()),
        update_interval_hours: Some(2), support_url: Some("https://t.me/sup".into()), web_page_url: Some("https://panel.example".into()),
        announce: Some("Ready".into()), announce_url: Some("https://t.me/news".into()), theme_url: Some("https://cdn.example/theme.json".into()),
        routing_url: Some("happ://routing/1".into()), profile_icon_url: Some("https://cdn.example/icon.png".into()), renew_url: Some("https://pay.example/r".into()),
        fallback_url: Some("https://nam-connect.online/tok".into()), provider_id: Some("GngjX0Dn".into()), hwid_required: true, hide_settings: true, update_always: true,
    };
    let resps = [
        IpcResponse::Profiles(vec![RedactedProfile {
            id: "p1".into(), name: "DE".into(), kind: "xray-json".into(), host: "vpn.test".into(), port: 443,
            security: "reality".into(), balancers_count: 2, balancer_types: "leastPing,leastLoad".into(),
            outbounds_count: 5, sub_tag: "green".into(),
        }]),
        IpcResponse::Subscriptions(vec![sub]),
        IpcResponse::Themes { active: "default".into(), available: vec!["default".into(), "obsidian-pq".into()] },
        IpcResponse::UpdateInfo { current_version: "0.1.0".into(), available_version: Some("0.2.0".into()), pq_verified: true, stage: "available".into(), detail: "ok".into() },
    ];
    for r in &resps { assert_eq!(IpcResponse::from_json_bytes(&r.to_json_bytes()).unwrap(), *r); }
    let IpcResponse::Profiles(lp) = IpcResponse::from_json_bytes(br#"{"resp":"profiles","profiles":[{"id":"p0","name":"Old","kind":"vless","host":"h","port":443,"security":"tls"}]}"#).unwrap() else { panic!("expected profiles") };
    assert_eq!((lp[0].balancers_count, lp[0].balancer_types.as_str(), lp[0].outbounds_count, lp[0].sub_tag.as_str()), (0, "", 0, ""));
}

#[test]
fn daemon_v2_redaction_and_concurrent_burst_workers() {
    let (dir, token) = (temp_test_dir("burst"), IpcAuthToken::new([0x4Du8; 32]));
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = ProfileStore::open(dir.join("profiles.wal")).unwrap();
    let mut xp = ServerProfile::new(ProxyKind::XrayJson, "edge.example".into(), 443);
    (xp.name, xp.security) = ("AutoBal".into(), "reality".into());
    xp.push_extra("xray_json", r#"{"outbounds":[{"id":"XRAY_RAW_SECRET_99"}]}"#);
    xp.push_extra("balancers_count", "2"); xp.push_extra("balancer_types", "leastPing,leastLoad"); xp.push_extra("outbounds_count", "5"); xp.push_extra("sub_tag", "green");
    store.upsert_profile(xp).unwrap();
    store.upsert_subscription("green", "https://sub.secret.example/SUPER_SECRET_SUB_TOK", SubscriptionMeta {
        upload: 10, download: 20, total: 1000, expire: 1_900_000_000, fallback_url: Some("https://nam-connect.online/tok".into()),
        provider_id: Some("GngjX0Dn".into()), update_always: true, hwid_required: true, hide_settings: true,
        announce: Some("Hello".into()), support_url: Some("https://t.me/sup".into()), theme_url: Some("https://cdn.example/t.json".into()), ..SubscriptionMeta::default()
    }).unwrap();
    drop(store);
    let svc = Arc::new(Mutex::new(DaemonService::with_token(DaemonController::open(&dir, true).unwrap(), "burst-v2", token.clone())));
    let (active, shutdown) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
    let ((c1, s1), (c2, s2)) = (MemoryPipeChannel::pair(), MemoryPipeChannel::pair());
    assert!(DaemonService::spawn_burst_client(Arc::clone(&svc), token.clone(), Arc::clone(&active), Arc::clone(&shutdown), s1, || {}));
    assert!(DaemonService::spawn_burst_client(Arc::clone(&svc), token.clone(), Arc::clone(&active), Arc::clone(&shutdown), s2, || {}));
    let tok2 = token.clone();
    let t2 = thread::spawn(move || {
        let mut cli = IpcClient::connect_memory(c2, tok2);
        assert!(matches!(cli.call(&IpcCommand::NetHeal { dry_run: true }).unwrap(), IpcResponse::Ok { .. }));
        assert!(matches!(cli.call(&IpcCommand::ImportSub { url: "ftp://bad.example/s".into(), hwid: Some("hw-1".into()) }).unwrap(), IpcResponse::Error { code: 400, .. }));
        let IpcResponse::UpdateInfo { current_version, stage, pq_verified, .. } = cli.call(&IpcCommand::UpdateStatus).unwrap() else { panic!("UpdateInfo") };
        assert_eq!((current_version.as_str(), stage.as_str(), pq_verified), (env!("CARGO_PKG_VERSION"), "idle", false));
    });
    let mut cli1 = IpcClient::connect_memory(c1, token);
    let secret_uuid = "11111111-2222-3333-4444-555555555555";
    let uri = format!("vless://{secret_uuid}@vpn.example.com:443?security=reality&pbk=TOPSECRETKEY&sid=SECRETSID42#Node1");
    assert!(matches!(cli1.call(&IpcCommand::ImportUri { uri }).unwrap(), IpcResponse::Ok { .. }));
    let list_resp = cli1.call(&IpcCommand::ListProfiles).unwrap();
    let wire_p = String::from_utf8(list_resp.to_json_bytes()).unwrap();
    for leak in [secret_uuid, "TOPSECRETKEY", "SECRETSID42", "XRAY_RAW_SECRET_99", "xray_json"] { assert!(!wire_p.contains(leak), "leaked {leak}"); }
    let IpcResponse::Profiles(profs) = list_resp else { panic!("Profiles") };
    let xj = profs.iter().find(|p| p.kind == "xray-json").expect("xray-json");
    assert_eq!((xj.balancers_count, xj.balancer_types.as_str(), xj.outbounds_count, xj.sub_tag.as_str()), (2, "leastPing,leastLoad", 5, "green"));
    let vless = profs.iter().find(|p| p.kind == "vless").expect("vless");
    assert!(vless.sub_tag.is_empty());
    let vless_id = vless.id.clone();

    let subs_resp = cli1.call(&IpcCommand::ListSubscriptions).unwrap();
    let wire_s = String::from_utf8(subs_resp.to_json_bytes()).unwrap();
    assert!(!wire_s.contains("SUPER_SECRET_SUB_TOK") && !wire_s.contains("sub.secret.example"));
    let IpcResponse::Subscriptions(s) = subs_resp else { panic!("Subscriptions") };
    assert_eq!((s.len(), s[0].tag.as_str(), s[0].provider_id.as_deref(), s[0].fallback_url.as_deref()), (1, "green", Some("GngjX0Dn"), None));
    assert!(s[0].update_always && s[0].hwid_required && s[0].hide_settings);
    assert_eq!((s[0].announce.as_deref(), s[0].support_url.as_deref(), s[0].theme_url.as_deref()), (Some("Hello"), Some("https://t.me/sup"), Some("https://cdn.example/t.json")));

    assert!(matches!(cli1.call(&IpcCommand::DeleteProfile { profile_id: vless_id }).unwrap(), IpcResponse::Ok { .. }));
    assert!(matches!(cli1.call(&IpcCommand::SetActiveTheme { theme_id: "obsidian-pq".into() }).unwrap(), IpcResponse::Ok { .. }));
    let IpcResponse::Themes { active: act, available } = cli1.call(&IpcCommand::ListThemes).unwrap() else { panic!("Themes") };
    assert!(act == "obsidian-pq" && available.iter().any(|t| t == "default"));
    assert!(matches!(cli1.call(&IpcCommand::Shutdown).unwrap(), IpcResponse::Ok { .. }));
    t2.join().unwrap(); DaemonService::drain_workers(&active);
    assert!(active.load(Ordering::Acquire) == 0 && shutdown.load(Ordering::Acquire));
    let _ = std::fs::remove_dir_all(&dir);
}
