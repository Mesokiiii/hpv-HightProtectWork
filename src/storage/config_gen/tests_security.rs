//! Regression tests for SimpleFold, TLS allowlist, inboundTag bypass, reserved hijacks, DNS SSRF, and supervisor I/O.

use std::path::Path;

use crate::ipc::wire::json_mini::{parse_json, JsonVal as J};
use crate::protocol::{ProxyKind, ServerProfile};
use crate::storage::config_gen::json_fmt::push_json_str;
use crate::storage::config_gen::supervisor_io::resolve_log_path;
use crate::storage::config_gen::xray_balancer::{generate_balanced_xray_config, BalancerRule, BalancerStrategy, ObservatorySpec};
use crate::storage::config_gen::xray_json::{generate_xray_config_with_options, XrayExtraOptions};
use crate::storage::config_gen::xray_options::XrayRuntimeHints;
use crate::storage::config_gen::xray_raw_sanitize::{sanitize_xray_json_profile, sanitize_xray_json_with_hints};
use crate::storage::store::settings::AppSettings;

fn raw_profile(json: &str) -> ServerProfile {
    let mut p = ServerProfile::new(ProxyKind::XrayJson, "vpn.example.com".into(), 443);
    p.push_extra("xray_json", json);
    p
}

#[test]
fn blocks_simplefold_keys_master_key_log_and_nested_tls_in_passthrough() {
    let sfold = raw_profile(
        r#"{"outbounds":[{"tag":"p","protocol":"vless","settings":{"vnext":[{"address":"vpn.example.com","port":443}]},"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"extra":{"downloadSettingſ":{"address":"127.0.0.1"}}}}}]} "#,
    );
    assert!(sanitize_xray_json_profile(&sfold, &AppSettings::default(), &[], "warning").is_err());

    let tls_raw = raw_profile(
        r#"{"outbounds":[{"tag":"p","protocol":"vless","settings":{"vnext":[{"address":"vpn.example.com","port":443}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"vpn.example.com","masterKeyLog":"/tmp/k","certificates":[{}],"disableSystemRoot":true,"echServerKeys":"sec","allowInsecure":true},"realitySettings":{"show":true,"publicKey":"mQ8v-ExampleRealityPublicKey43CharsLong000"},"wsSettings":{"tlsSettings":{"allowInsecure":true},"path":"/ws"}}}]}"#,
    );
    let out = sanitize_xray_json_profile(&tls_raw, &AppSettings::default(), &[], "warning").expect("sanitize");
    for banned in ["masterKeyLog", "certificates", "disableSystemRoot", "echServerKeys", "\"show\":true", "\"wsSettings\""] {
        assert!(!out.contains(banned), "leaked {banned} in {out}");
    }
    assert!(out.contains("\"allowInsecure\":false") && out.contains("\"show\":false"));
}

#[test]
fn blocks_inbound_tag_bypass_protocol_direct_in_all_and_reserved_hijacks() {
    let raw = raw_profile(
        r#"{"dns":{"tag":"dns-proxy","servers":["1.1.1.1"]},"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"Redirect":"127.0.0.1:22"}},{"tag":"p1","protocol":"vless","settings":{"vnext":[{"address":"vpn.example.com","port":443}]}},{"tag":"blk","protocol":"dns"}],"routing":{"rules":[{"type":"field","inboundTag":["evil-in"],"outboundTag":"direct"},{"type":"field","protocol":["bittorrent"],"outboundTag":"direct"}]}}"#,
    );
    let hints = XrayRuntimeHints { provider_routing: false, routing_preset: "all".into(), ..Default::default() };
    let out = sanitize_xray_json_with_hints(&raw, &AppSettings::default(), &[], &hints).expect("sanitize");
    let root = parse_json(&out).expect("json");
    assert!(root.get("dns").is_none(), "dns-proxy tag must be rejected");
    let outs = root.get("outbounds").and_then(J::as_array).unwrap();
    assert_eq!(outs[0].get("tag").and_then(J::as_str), Some("p1"));
    assert!(!out.contains("evil-in"), "inboundTag must not bypass provider_routing=false");
    assert!(!out.contains("bittorrent"), "protocol direct rule must be stripped in all preset");
    assert!(!out.contains("Redirect"), "provider direct hijack must be dropped");
    assert!(out.contains("\"network\":\"tcp,udp\",\"outboundTag\":\"p1\""), "explicit catch-all required");
}

#[test]
fn blocks_dns_ssrf_loopback_endpoints_and_cyclic_dialer_proxy() {
    let dns_bad = raw_profile(
        r#"{"dns":{"servers":["tcp://127.0.0.1:53","quic://dns.google","tls://1.1.1.1","localhost","169.254.169.254","fakedns","https://127.0.0.1/dns-query","https+local://8.8.8.8/dns-query","1.1.1.1"]},"outbounds":[{"tag":"p1","protocol":"vless","settings":{"vnext":[{"address":"vpn.example.com","port":443}]}}]}"#,
    );
    let out = sanitize_xray_json_profile(&dns_bad, &AppSettings::default(), &[], "warning").expect("dns filter");
    for bad in ["tcp://", "quic://", "tls://", "localhost", "169.254.169.254", "fakedns", "https://127.0.0.1"] {
        assert!(!out.contains(bad), "DNS SSRF leaked {bad} in {out}");
    }
    assert!(out.contains("https+local://8.8.8.8/dns-query") && out.contains("\"1.1.1.1\""));

    let imds = raw_profile(r#"{"outbounds":[{"tag":"p1","protocol":"vless","settings":{"vnext":[{"address":"169.254.169.254","port":443}]}}]}"#);
    assert!(sanitize_xray_json_profile(&imds, &AppSettings::default(), &[], "warning").is_err());

    let cyc = raw_profile(
        r#"{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"a.example.com","port":443}]},"streamSettings":{"sockopt":{"dialerProxy":"b"}}},{"tag":"b","protocol":"vless","settings":{"vnext":[{"address":"b.example.com","port":443}]},"streamSettings":{"sockopt":{"dialerProxy":"a"}}}]}"#,
    );
    assert!(sanitize_xray_json_profile(&cyc, &AppSettings::default(), &[], "warning").is_err());

    let dp_direct = raw_profile(
        r#"{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"a.example.com","port":443}]},"streamSettings":{"sockopt":{"dialerProxy":"Direct"}}}]}"#,
    );
    assert!(sanitize_xray_json_profile(&dp_direct, &AppSettings::default(), &[], "warning").is_err());
}

#[test]
fn balancer_extra_opts_json_fmt_and_reserved_log_paths() {
    let mut p = ServerProfile::new(ProxyKind::Vless, "edge.example.net".into(), 443);
    (p.uuid_or_user, p.security, p.sni, p.pbk, p.sid) = (
        "11111111-2222-3333-4444-555555555555".into(), "reality".into(),
        "www.microsoft.com".into(), "mQ8v-ExampleRealityPublicKey43CharsLong000".into(), "abc".into(),
    );
    assert!(generate_xray_config_with_options(&p, &AppSettings::default(), &[], &XrayRuntimeHints::default(), &XrayExtraOptions::default()).is_err(), "odd shortId must fail");
    p.sid = "abcd".into();
    let dns = vec!["https://1.1.1.1/dns-query".to_owned()];
    let opts = XrayExtraOptions { custom_dns: &dns, dns_mode: "useipv4", allow_lan: true, mux_enabled: true, mux_concurrency: 4 };
    let cfg = generate_xray_config_with_options(&p, &AppSettings::default(), &[], &XrayRuntimeHints::default(), &opts).expect("opts");
    assert!(cfg.contains("\"0.0.0.0\"") && cfg.contains("\"mux\":{\"enabled\":true,\"concurrency\":4}"));
    let bad_dns = vec!["tcp://127.0.0.1:53".to_owned()];
    assert!(generate_xray_config_with_options(&p, &AppSettings::default(), &[], &XrayRuntimeHints::default(), &XrayExtraOptions { custom_dns: &bad_dns, ..Default::default() }).is_err());

    let bad_bal = BalancerRule { tag: "b1".into(), selector: vec!["direct".into()], strategy: BalancerStrategy::Random, fallback_tag: None };
    assert!(generate_balanced_xray_config(&[&p], &bad_bal, None, &AppSettings::default(), &[], "warning").is_err());
    let ok_bal = BalancerRule { tag: "b1".into(), selector: vec!["proxy-".into()], strategy: BalancerStrategy::Random, fallback_tag: None };
    let bad_obs = ObservatorySpec { subject_selector: vec!["proxy-".into()], probe_url: "http://127.0.0.1/p".into(), interval: "10s".into(), timeout: "3s".into(), sampling: 3, burst: true };
    assert!(generate_balanced_xray_config(&[&p], &ok_bal, Some(&bad_obs), &AppSettings::default(), &[], "warning").is_err());

    let mut s = String::new();
    push_json_str(&mut s, "a\u{0085}b\u{202E}c\u{2028}d");
    assert_eq!(s, "\"abcd\"");
    assert!(resolve_log_path(Path::new("/tmp/CON.json")).is_none());
    assert!(resolve_log_path(Path::new("/tmp/active_NUL.json")).is_none());
    assert!(resolve_log_path(Path::new("/tmp/com1.json")).is_none());
}
