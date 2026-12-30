//! Unit tests for WAL V1/V2/V3/V4 subscription codec, `ProxyKind::XrayJson` WAL codec,
//! raw Xray JSON balancer sanitizer, and programmatic `generate_balanced_xray_config`.

use crate::ipc::wire::json_mini::parse_json;
use crate::protocol::{ProxyKind, ServerProfile, SubscriptionMeta};
use crate::storage::config_gen::{generate_balanced_xray_config, generate_xray_config_with_loglevel, BalancerRule, BalancerStrategy, LeastLoadCost, LeastLoadSettings, ObservatorySpec};
use crate::storage::format::codec::{put_bool, put_opt_str, put_opt_u32, put_str, put_u32, put_u64};
use crate::storage::store::profile_codec::{decode_profile, encode_profile};
use crate::storage::store::settings::AppSettings;
use crate::storage::store::sub_codec::{decode_subscription, encode_subscription, SubscriptionEntry};

#[test]
fn wal_subscription_v4_roundtrip_and_v1_v2_v3_backward_compat() {
    let mut entry = SubscriptionEntry {
        tag: "catalyc".into(), url: "https://sub.catalyc.example/v1".into(),
        meta: SubscriptionMeta {
            upload: 111, download: 222, total: 9999, expire: 1_900_000_000,
            profile_title: Some("⚡ Catalyc".into()), update_interval_hours: Some(6),
            support_url: Some("https://t.me/sup".into()), web_page_url: Some("https://panel.example".into()),
            announce: Some("Готово".into()), theme_url: Some("https://cdn.example/t.json".into()),
            announce_url: Some("https://t.me/news".into()), routing_url: Some("happ://routing/abc".into()),
            content_disposition_name: Some("Catalyc.txt".into()), profile_icon_url: Some("https://cdn.example/i.png".into()),
            renew_url: Some("https://pay.example/renew".into()), hwid_required: true, hide_settings: true,
            extra_headers: vec![("x-provider-id".into(), "cat-1".into()), ("happ-custom".into(), "v2".into())],
            fallback_url: Some("https://nam-connect.online/tok".into()), provider_id: Some("GngjX0Dn".into()), update_always: true,
            ..Default::default()
        },
    };
    entry.meta.sync_legacy_policy_bits();
    let enc = encode_subscription(&entry);
    assert_eq!(enc[0], 5);
    assert_eq!(decode_subscription(&enc).expect("decode v5"), entry);
    let build_legacy = |ver: u8| {
        let mut b = vec![ver];
        put_str(&mut b, "legacy"); put_str(&mut b, "https://old.example/sub");
        for n in [10u64, 20, 300, 1_800_000_000] { put_u64(&mut b, n); }
        put_opt_str(&mut b, Some("Old Title")); put_opt_u32(&mut b, Some(12));
        put_opt_str(&mut b, Some("https://t.me/old")); put_opt_str(&mut b, None); put_opt_str(&mut b, Some("Legacy note"));
        if ver >= 2 { put_opt_str(&mut b, Some("https://cdn.example/v2.css")); }
        if ver >= 3 {
            put_opt_str(&mut b, Some("https://t.me/v3news")); put_opt_str(&mut b, None); put_opt_str(&mut b, None); put_opt_str(&mut b, None);
            put_opt_str(&mut b, Some("https://pay.example/v3")); put_bool(&mut b, true); put_bool(&mut b, true);
            put_u32(&mut b, 1); put_str(&mut b, "happ-custom"); put_str(&mut b, "v3");
        }
        b
    };
    let v1 = decode_subscription(&build_legacy(1)).expect("decode v1");
    assert_eq!((v1.tag.as_str(), v1.meta.upload, v1.meta.theme_url.as_deref()), ("legacy", 10, None));
    assert!(!v1.meta.hwid_required && !v1.meta.update_always && v1.meta.fallback_url.is_none());
    let v2 = decode_subscription(&build_legacy(2)).expect("decode v2");
    assert_eq!(v2.meta.theme_url.as_deref(), Some("https://cdn.example/v2.css"));
    assert!(v2.meta.renew_url.is_none() && v2.meta.provider_id.is_none() && !v2.meta.update_always);
    let v3 = decode_subscription(&build_legacy(3)).expect("decode v3");
    assert_eq!((v3.meta.announce_url.as_deref(), v3.meta.renew_url.as_deref()), (Some("https://t.me/v3news"), Some("https://pay.example/v3")));
    assert!(v3.meta.hwid_required && v3.meta.hide_settings && v3.meta.extra_headers == vec![("happ-custom".into(), "v3".into())]);
    assert!(v3.meta.fallback_url.is_none() && v3.meta.provider_id.is_none() && !v3.meta.update_always);
}

#[test]
fn wal_profile_roundtrip_for_xray_json() {
    let mut p = ServerProfile::new(ProxyKind::XrayJson, "edge1.catalyc.example".into(), 443);
    (p.name, p.network, p.security, p.sni) = ("Auto Bal".into(), "tcp".into(), "reality".into(), "www.microsoft.com".into());
    p.push_extra("xray_json", r#"{"outbounds":[{"tag":"p-0","protocol":"freedom"}]}"#);
    p.push_extra("balancers_count", "2"); p.push_extra("balancer_types", "leastPing,leastLoad"); p.finalize_id();
    assert_eq!(decode_profile(&encode_profile(&p).expect("encode xray_json profile")).expect("decode xray_json profile"), p);
}

#[test]
fn sanitize_untrusted_xray_json_preserves_balancers_and_strips_hostiles() {
    let raw = r#"{
        "log": {"access": "/tmp/pwn", "loglevel": "debug"},
        "api": {"tag": "api"}, "stats": {}, "policy": {"levels": {"0": {}}},
        "inbounds": [{"listen": "0.0.0.0", "port": 9999, "protocol": "socks"}],
        "dns": {"queryStrategy": "UseIP", "servers": ["https://1.1.1.1/dns-query"]},
        "burstObservatory": {"subjectSelector": ["p-"], "pingConfig": {"destination": "https://www.gstatic.com/generate_204", "interval": "30s", "sampling": 3}},
        "observatory": {"subjectSelector": ["p-"], "probeUrl": "file:///etc/passwd"},
        "outbounds": [
            {"tag": "p-1", "protocol": "vless", "settings": {"vnext": [{"address": "edge.example", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555555"}]}]},
             "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "edge.example", "allowInsecure": true}, "sockopt": {"tcpFastOpen": true, "mark": 255}}},
            {"tag": "to-others", "protocol": "loopback", "settings": {"inboundTag": "bal-loop"}},
            {"tag": "hijack-socks", "protocol": "loopback", "settings": {"inboundTag": "socks"}},
            {"tag": "frag-out", "protocol": "freedom", "settings": {"fragment": {"packets": "tlshello", "length": "10-20", "interval": "10"}}}
        ],
        "routing": {
            "balancers": [
                {"tag": "b-rand", "selector": ["p-"], "strategy": {"type": "random"}},
                {"tag": "b-rr", "selector": ["p-"], "strategy": {"type": "roundRobin"}},
                {"tag": "b-ping", "selector": ["p-"], "strategy": {"type": "leastPing"}},
                {"tag": "b-load", "selector": ["p-"], "fallbackTag": "p-1", "strategy": {"type": "leastLoad", "settings": {"expected": 2, "maxRTT": "500ms", "tolerance": 0.2, "baselines": ["1s"], "costs": [{"match": "p-1", "regexp": false, "value": 0.5}]}}}
            ],
            "rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "frag-out"}]
        }
    }"#;
    let mut prof = ServerProfile::new(ProxyKind::XrayJson, "edge.example".into(), 443);
    prof.push_extra("xray_json", raw);
    let out = generate_xray_config_with_loglevel(&prof, &AppSettings::default(), &[], "info").expect("sanitize");
    assert!(parse_json(&out).is_ok());
    for keep in [
        "\"loglevel\":\"info\"", "\"listen\":\"127.0.0.1\",\"port\":10808", "\"listen\":\"127.0.0.1\",\"port\":10809",
        "\"random\"", "\"roundRobin\"", "\"leastPing\"", "\"leastLoad\"", "\"tolerance\":0.2",
        "\"costs\"", "\"baselines\":[\"1s\"]", "\"maxRTT\":\"500ms\"", "\"fallbackTag\":\"p-1\"",
        "\"burstObservatory\"", "\"loopback\"", "\"fragment\"", "\"tcpFastOpen\":true",
        "\"dns\"", "\"allowInsecure\":false", "\"10.0.0.0/8\"", "\"192.168.0.0/16\"", "\"fc00::/7\"",
    ] { assert!(out.contains(keep), "missing '{keep}' in {out}"); }
    for drop in [
        "\"0.0.0.0\"", "\"api\"", "\"stats\"", "\"policy\"", "\"allowInsecure\":true",
        "/tmp/pwn", "file:///etc/passwd", "geoip:private", "\"mark\":255", "hijack-socks",
    ] { assert!(!out.contains(drop), "unexpected '{drop}' in {out}"); }

    let mut obs_prof = ServerProfile::new(ProxyKind::XrayJson, "edge.example".into(), 443);
    obs_prof.push_extra("xray_json", r#"{"observatory":{"subjectSelector":["p-"],"probeUrl":"https://www.gstatic.com/generate_204","probeInterval":"30s"},"outbounds":[{"tag":"p-1","protocol":"freedom"}]}"#);
    let obs_out = generate_xray_config_with_loglevel(&obs_prof, &AppSettings::default(), &[], "warning").expect("valid obs");
    assert!(obs_out.contains("\"observatory\"") && obs_out.contains("https://www.gstatic.com/generate_204"));
}

#[test]
fn programmatic_balanced_xray_config_least_load_and_least_ping() {
    let mut p0 = ServerProfile::new(ProxyKind::Vless, "nl.example.net".into(), 443);
    (p0.uuid_or_user, p0.security, p0.sni) = ("11111111-2222-3333-4444-555555555555".into(), "tls".into(), "nl.example.net".into());
    let mut p1 = ServerProfile::new(ProxyKind::Trojan, "de.example.net".into(), 443);
    p1.secret = "pw-secret".into();
    let settings = AppSettings::default();

    let bal_load = BalancerRule {
        tag: "auto-load".into(), selector: vec!["proxy-".into()], fallback_tag: Some("proxy-0".into()),
        strategy: BalancerStrategy::LeastLoad(LeastLoadSettings {
            expected: 2, max_rtt: "400ms".into(), tolerance: "0.2".into(), baselines: vec!["1s".into()],
            costs: vec![LeastLoadCost { match_expr: "proxy-0".into(), regexp: false, value: "0.5".into() }],
        }),
    };
    let burst = ObservatorySpec {
        subject_selector: vec!["proxy-".into()], probe_url: "https://www.gstatic.com/generate_204".into(),
        interval: "30s".into(), timeout: "5s".into(), sampling: 3, burst: true,
    };
    let json_load = generate_balanced_xray_config(&[&p0, &p1], &bal_load, Some(&burst), &settings, &[], "info").expect("balanced load");
    assert!(parse_json(&json_load).is_ok());
    for k in ["\"leastLoad\"", "\"tolerance\":0.2", "\"burstObservatory\"", "\"proxy-0\"", "\"proxy-1\"", "\"fallbackTag\":\"proxy-0\"", "\"127.0.0.1\""] {
        assert!(json_load.contains(k), "missing '{k}' in {json_load}");
    }

    let bal_ping = BalancerRule { tag: "auto-ping".into(), selector: vec!["proxy-".into()], strategy: BalancerStrategy::LeastPing, fallback_tag: None };
    let json_ping = generate_balanced_xray_config(&[&p0, &p1], &bal_ping, Some(&ObservatorySpec { burst: false, ..burst }), &settings, &[], "warning").expect("balanced ping");
    assert!(parse_json(&json_ping).is_ok() && json_ping.contains("\"leastPing\"") && json_ping.contains("\"observatory\"") && json_ping.contains("\"balancerTag\":\"auto-ping\""));
}
