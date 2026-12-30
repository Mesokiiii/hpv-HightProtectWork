//! Unit tests for sanitized Xray JSON config generation and `CoreSupervisor` security.

use std::fs;

use crate::protocol::{ProxyKind, ServerProfile};
use crate::routing::RouteAction;
use crate::storage::config_gen::supervisor::{CoreSupervisor, SupervisorConfig};
use crate::storage::config_gen::verify::{compute_file_sha3_512, verify_core_binary};
use crate::storage::config_gen::xray_json::{generate_xray_config, generate_xray_config_with_loglevel};
use crate::storage::store::route_codec::RouteMatchKind;
use crate::storage::store::routes::RouteRuleStore;
use crate::storage::store::settings::AppSettings;
use crate::storage::tests::TempDir;
use crate::storage::StorageError;

#[test]
fn generate_xray_config_vless_reality_sanitized() {
    let mut profile = ServerProfile::new(ProxyKind::Vless, "vless.example.net".into(), 443);
    profile.uuid_or_user = "a1b2c3d4-e5f6-4789-9abc-def012345678".into();
    profile.network = "tcp".into();
    profile.security = "reality".into();
    profile.sni = "www.microsoft.com".into();
    profile.pbk = "mQ8v-ExampleRealityPublicKey43CharsLong000".into();
    profile.sid = "0123abcd".into();
    profile.fp = "chrome".into();
    profile.push_extra("flow", "xtls-rprx-vision");
    profile.push_extra("spx", "/");
    profile.push_extra("pqv", "MLDSA65VerifyKeyToken0123456789");

    let settings = AppSettings::default();
    let dir = TempDir::new("xray_rules");
    let mut rstore = RouteRuleStore::open(dir.path().join("r.wal")).expect("open");
    rstore.add_rule(RouteMatchKind::DomainSuffix, "ads.example", RouteAction::Block).unwrap();
    rstore.add_rule(RouteMatchKind::CidrV4, "198.51.100.0/24", RouteAction::Direct).unwrap();
    let json = generate_xray_config(&profile, &settings, &rstore.list_rules()).expect("gen xray json");

    for needle in [
        "\"loglevel\":\"warning\"", "\"protocol\":\"vless\"", "\"security\":\"reality\"",
        "\"serverName\":\"www.microsoft.com\"", "\"publicKey\":\"mQ8v-ExampleRealityPublicKey43CharsLong000\"",
        "\"shortId\":\"0123abcd\"", "\"flow\":\"xtls-rprx-vision\"",
        "\"mldsa65Verify\":\"MLDSA65VerifyKeyToken0123456789\"",
        "\"listen\":\"127.0.0.1\",\"port\":10808", "\"listen\":\"127.0.0.1\",\"port\":10809",
        "\"domain:ads.example\"", "\"198.51.100.0/24\"",
        "\"127.0.0.0/8\"", "\"10.0.0.0/8\"", "\"172.16.0.0/12\"", "\"192.168.0.0/16\"",
        "\"169.254.0.0/16\"", "\"::1/128\"", "\"fc00::/7\"", "\"fe80::/10\"",
    ] { assert!(json.contains(needle), "missing '{needle}' in {json}"); }
    for forbidden in ["geoip:private", "\"0.0.0.0\"", "\"api\"", "\"stats\"", "\"allowInsecure\":true"] {
        assert!(!json.contains(forbidden), "unexpected '{forbidden}' in {json}");
    }
    let pq = ServerProfile::new(ProxyKind::PqNative, "pq.example.net".into(), 4433);
    assert!(matches!(generate_xray_config(&pq, &settings, &[]), Err(StorageError::InvalidFormat(_))));
}

#[test]
fn generate_xray_config_xhttp_extra_transports_and_loglevel() {
    let settings = AppSettings::default();
    let mut xhttp = ServerProfile::new(ProxyKind::Vless, "xhttp.example.net".into(), 443);
    xhttp.uuid_or_user = "a1b2c3d4-e5f6-4789-9abc-def012345678".into();
    (xhttp.network, xhttp.security, xhttp.sni, xhttp.path) = ("xhttp".into(), "tls".into(), "xhttp.example.net".into(), "/xhttp".into());
    xhttp.push_extra("extra", r#"{"xmux":{"maxConnections":1,"hKeepAlivePeriod":15},"evilField":"drop"}"#);

    let xjson = generate_xray_config_with_loglevel(&xhttp, &settings, &[], "info").expect("xhttp info");
    assert!(xjson.contains("\"loglevel\":\"info\"") && xjson.contains("\"allowInsecure\":false"));
    assert!(xjson.contains("\"extra\":{\"xmux\":{\"maxConnections\":1,\"hKeepAlivePeriod\":15}}"));
    assert!(!xjson.contains("evilField"));
    for bad in ["trace", "INFO", "verbose", ""] {
        assert!(matches!(generate_xray_config_with_loglevel(&xhttp, &settings, &[], bad), Err(StorageError::InvalidFormat(_))));
    }

    let mut hup = ServerProfile::new(ProxyKind::Vless, "hup.example.net".into(), 443);
    hup.uuid_or_user = "a1b2c3d4-e5f6-4789-9abc-def012345678".into();
    (hup.network, hup.security, hup.path) = ("httpupgrade".into(), "tls".into(), "/up".into());
    hup.push_extra("host", "cdn.example.net");
    assert!(generate_xray_config(&hup, &settings, &[]).expect("hup")
        .contains("\"httpupgradeSettings\":{\"path\":\"/up\",\"host\":\"cdn.example.net\"}"));

    let mut grpc = ServerProfile::new(ProxyKind::Vless, "grpc.example.net".into(), 443);
    grpc.uuid_or_user = "a1b2c3d4-e5f6-4789-9abc-def012345678".into();
    (grpc.network, grpc.security) = ("grpc".into(), "tls".into());
    grpc.push_extra("serviceName", "tun");
    grpc.push_extra("mode", "multi");
    grpc.push_extra("authority", "grpc.example.net");
    assert!(generate_xray_config(&grpc, &settings, &[]).expect("grpc")
        .contains("\"grpcSettings\":{\"serviceName\":\"tun\",\"multiMode\":true,\"authority\":\"grpc.example.net\"}"));
}

#[test]
fn generate_xray_config_supports_vmess_trojan_and_shadowsocks() {
    let settings = AppSettings::default();
    let mut vmess = ServerProfile::new(ProxyKind::Vmess, "vm.example.net".into(), 8443);
    vmess.uuid_or_user = "00000000-1111-2222-3333-444444444444".into();
    (vmess.network, vmess.security, vmess.path) = ("ws".into(), "tls".into(), "/ws".into());
    let vmess_json = generate_xray_config(&vmess, &settings, &[]).expect("vmess");
    assert!(vmess_json.contains("\"protocol\":\"vmess\"") && vmess_json.contains("\"allowInsecure\":false"));

    let mut trojan = ServerProfile::new(ProxyKind::Trojan, "tr.example.net".into(), 443);
    trojan.secret = "s3cr3t\"quoted".into();
    let trojan_json = generate_xray_config(&trojan, &settings, &[]).expect("trojan");
    assert!(trojan_json.contains("\"protocol\":\"trojan\"") && trojan_json.contains("s3cr3t\\\"quoted"));

    let mut ss = ServerProfile::new(ProxyKind::Shadowsocks, "ss.example.net".into(), 8388);
    (ss.uuid_or_user, ss.secret) = ("2022-blake3-aes-256-gcm".into(), "base64key".into());
    let ss_json = generate_xray_config(&ss, &settings, &[]).expect("ss");
    assert!(ss_json.contains("\"protocol\":\"shadowsocks\"") && ss_json.contains("\"streamSettings\""));
    (ss.uuid_or_user, ss.secret) = ("rc4-md5".into(), "base64key".into());
    assert!(generate_xray_config(&ss, &settings, &[]).is_err());
    trojan.security = "none".into();
    assert!(generate_xray_config(&trojan, &settings, &[]).is_err());
    let mut non_raw = ServerProfile::new(ProxyKind::Vless, "v.example.net".into(), 443);
    non_raw.uuid_or_user = "00000000-1111-2222-3333-444444444444".into();
    non_raw.push_extra("xray_json", r#"{"outbounds":[{"tag":"evil","protocol":"freedom"}]}"#);
    assert!(generate_xray_config(&non_raw, &settings, &[]).expect("non-raw").contains("\"protocol\":\"vless\""));
}

#[test]
fn core_supervisor_enforces_allowlist_and_sha3_512() {
    let dir = TempDir::new("supervisor");
    let (allowed_dir, rogue_dir) = (dir.path().join("bin"), dir.path().join("rogue"));
    fs::create_dir_all(&allowed_dir).unwrap();
    fs::create_dir_all(&rogue_dir).unwrap();

    let fake_xray = allowed_dir.join("xray.exe");
    fs::write(&fake_xray, b"stub-xray-binary-image").unwrap();
    let digest = compute_file_sha3_512(&fake_xray).expect("sha3-512");
    assert!(verify_core_binary(&fake_xray, &digest, &[allowed_dir.clone()]).is_ok());

    let mut bad_digest = digest;
    bad_digest[0] ^= 0xFF;
    assert!(matches!(verify_core_binary(&fake_xray, &bad_digest, &[allowed_dir.clone()]), Err(StorageError::SecurityViolation(_))));

    let bad_name = allowed_dir.join("cmd.exe");
    fs::write(&bad_name, b"stub-xray-binary-image").unwrap();
    assert!(matches!(verify_core_binary(&bad_name, &digest, &[allowed_dir.clone()]), Err(StorageError::SecurityViolation(_))));

    let rogue_xray = rogue_dir.join("xray.exe");
    fs::write(&rogue_xray, b"stub-xray-binary-image").unwrap();
    let mut sup = CoreSupervisor::new();
    let cfg = SupervisorConfig {
        exe_path: rogue_xray, allowed_dirs: vec![allowed_dir],
        expected_sha3_512: digest, config_path: dir.path().join("xray.json"),
    };
    assert!(matches!(sup.start(&cfg, "{}"), Err(StorageError::SecurityViolation(_))));
    assert!(!sup.is_running());
}
