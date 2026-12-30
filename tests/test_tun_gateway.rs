//! Isolated integration tests for TUN gateway config, SOCKS UDP loopback,
//! profile host/IPv4 extraction, and dry-run TUN/Proxy mode switching.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use new_hpw::app::daemon::controller::DaemonController;
use new_hpw::app::ui::dashboard::ConnectionPhase;
use new_hpw::ipc::commands::{CommandHandler, IpcCommand, IpcResponse};
use new_hpw::ipc::wire::json_mini::parse_json;
use new_hpw::os::net::tun_os::{extract_profile_hosts, resolve_profile_ipv4s};
use new_hpw::protocol::{parse_proxy_uri, ProxyKind, ServerProfile};
use new_hpw::storage::config_gen::{
    generate_tun_gateway_config, generate_xray_config, sanitize_xray_json_profile,
};
use new_hpw::storage::AppSettings;

const URI_A: &str = "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=reality&sni=example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA#srv-a";
const URI_B: &str = "vless://22222222-2222-2222-2222-222222222222@203.0.113.20:443?security=reality&sni=example.org&pbk=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB#srv-b";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("newhpw_tun_it_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn xray_json_profile(host: &str, raw_json: &str) -> ServerProfile {
    let mut p = ServerProfile::new(ProxyKind::XrayJson, host.to_owned(), 443);
    p.push_extra("xray_json", raw_json);
    p.finalize_id();
    p
}

#[test]
fn tun_gateway_config_valid_and_rejects_bad_inputs() {
    let cfg = generate_tun_gateway_config("hpw-tun0", 1500, 10808, "warning")
        .expect("valid tun gateway config");
    let parsed = parse_json(&cfg).expect("valid JSON output");
    assert_eq!(parsed.get("log").and_then(|v| v.get("loglevel")).and_then(|v| v.as_str()), Some("warning"));
    for needle in [
        "\"protocol\":\"tun\"",
        "\"name\":\"hpw-tun0\"",
        "\"MTU\":1500",
        "\"relay-socks\"",
        "\"127.0.0.1\"",
        "10808",
        "\"sniffing\"",
    ] {
        assert!(cfg.contains(needle), "expected {needle} in {cfg}");
    }
    assert!(generate_tun_gateway_config("../bad", 1500, 10808, "warning").is_err());
    assert!(generate_tun_gateway_config("hpw-tun0", 100, 10808, "warning").is_err());
    assert!(generate_tun_gateway_config("hpw-tun0", 1500, 0, "warning").is_err());
    assert!(generate_tun_gateway_config("hpw-tun0", 1500, 10808, "trace").is_err());
}

#[test]
fn socks_inbound_includes_loopback_udp_ip() {
    let settings = AppSettings::default();
    let vless = parse_proxy_uri(URI_A).expect("parse vless");
    let vless_cfg = generate_xray_config(&vless, &settings, &[]).expect("vless xray json");
    assert!(parse_json(&vless_cfg).is_ok());
    assert!(vless_cfg.contains("\"udp\":true"), "missing udp:true in {vless_cfg}");
    assert!(vless_cfg.contains("\"ip\":\"127.0.0.1\""), "missing loopback udp ip in {vless_cfg}");

    let raw = r#"{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"1.1.1.1","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111","encryption":"none"}]}]}}]}"#;
    let xj = xray_json_profile("xray-json", raw);
    let sanitized = sanitize_xray_json_profile(&xj, &settings, &[], "warning")
        .expect("sanitize xray_json");
    assert!(parse_json(&sanitized).is_ok());
    assert!(sanitized.contains("\"udp\":true"), "missing udp:true in {sanitized}");
    assert!(sanitized.contains("\"ip\":\"127.0.0.1\""), "missing loopback udp ip in {sanitized}");
}

#[test]
fn extract_hosts_covers_vless_hysteria2_and_balancers() {
    let vless = parse_proxy_uri(URI_A).expect("parse vless");
    assert_eq!(extract_profile_hosts(&vless), vec!["198.51.100.10"]);
    assert_eq!(resolve_profile_ipv4s(&vless), vec![Ipv4Addr::new(198, 51, 100, 10)]);

    let hy2_raw = r#"{"outbounds":[{"tag":"hy2","protocol":"hysteria2","settings":{"address":"203.0.113.42","port":443}},{"tag":"direct","protocol":"freedom"}]}"#;
    let hy2 = xray_json_profile("xray-json", hy2_raw);
    assert_eq!(extract_profile_hosts(&hy2), vec!["203.0.113.42"]);
    assert_eq!(resolve_profile_ipv4s(&hy2), vec![Ipv4Addr::new(203, 0, 113, 42)]);

    let bal_raw = concat!(
        r#"{"outbounds":["#,
        r#"{"tag":"n1","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.21","port":443}]}},"#,
        r#"{"tag":"n2","protocol":"trojan","settings":{"servers":[{"address":"203.0.113.55","port":443}]}},"#,
        r#"{"tag":"lan","protocol":"socks","settings":{"servers":[{"address":"192.168.1.10","port":1080}]}},"#,
        r#"{"tag":"direct","protocol":"freedom","settings":{"address":"198.51.100.99"}},"#,
        r#"{"tag":"block","protocol":"blackhole"}"#,
        r#"]}"#
    );
    let bal = xray_json_profile("multi-outbound", bal_raw);
    let hosts = extract_profile_hosts(&bal);
    assert_eq!(hosts, vec!["198.51.100.21", "203.0.113.55", "192.168.1.10"]);
    let ips = resolve_profile_ipv4s(&bal);
    assert_eq!(ips, vec![Ipv4Addr::new(198, 51, 100, 21), Ipv4Addr::new(203, 0, 113, 55)]);
}

#[test]
fn dry_run_tun_and_proxy_mode_switching() {
    let dir = temp_dir("mode_switch");
    let mut ctrl = DaemonController::open(&dir, true).expect("open dry-run controller");
    let pa = ctrl.import_uri(URI_A).expect("import A");
    let pb = ctrl.import_uri(URI_B).expect("import B");

    assert!(matches!(ctrl.handle(IpcCommand::Connect { profile_id: pa.id.clone(), tun_mode: true }), IpcResponse::Ok { .. }));
    let s1 = ctrl.dashboard_snapshot();
    assert_eq!((s1.phase, s1.active_profile.as_str()), (ConnectionPhase::Connected, pa.id.as_str()));
    assert!(matches!(ctrl.handle(IpcCommand::Status), IpcResponse::Status { connected: true, tun_mode: true, .. }));

    // Server A -> Server B while staying in TUN mode.
    assert!(matches!(ctrl.handle(IpcCommand::Connect { profile_id: pb.id.clone(), tun_mode: true }), IpcResponse::Ok { .. }));
    let s2 = ctrl.dashboard_snapshot();
    assert!(s2.epoch > s1.epoch && s2.active_profile == pb.id);
    assert!(matches!(ctrl.handle(IpcCommand::Status), IpcResponse::Status { connected: true, tun_mode: true, .. }));

    // TUN -> Proxy mode switch.
    assert!(matches!(ctrl.handle(IpcCommand::Connect { profile_id: pb.id.clone(), tun_mode: false }), IpcResponse::Ok { .. }));
    assert!(matches!(ctrl.handle(IpcCommand::Status), IpcResponse::Status { connected: true, tun_mode: false, .. }));

    // Proxy -> TUN mode switch.
    assert!(matches!(ctrl.handle(IpcCommand::Connect { profile_id: pa.id.clone(), tun_mode: true }), IpcResponse::Ok { .. }));
    assert!(matches!(ctrl.handle(IpcCommand::Status), IpcResponse::Status { connected: true, tun_mode: true, .. }));

    // Clean disconnect tears down TUN state and active profile.
    assert!(matches!(ctrl.handle(IpcCommand::Disconnect), IpcResponse::Ok { .. }));
    assert!(matches!(
        ctrl.handle(IpcCommand::Status),
        IpcResponse::Status { connected: false, active_profile: None, tun_mode: false, .. }
    ));

    drop(ctrl);
    let _ = std::fs::remove_dir_all(&dir);
}
