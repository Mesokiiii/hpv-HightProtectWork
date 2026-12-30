//! Unit tests for `AppSettings`, `AppSettingsV2`, `ProfileStore`, `RouteRuleStore`, and `GeodataCaps`.

use crate::protocol::{ProxyKind, ServerProfile, SubscriptionMeta};
use crate::routing::geodata::{detect_geodata_caps, probe_geodata_dir};
use crate::routing::{RouteAction, RouteContext, RoutingEngine};
use crate::storage::store::profiles::ProfileStore;
use crate::storage::store::route_codec::{decode_route_rule, encode_route_rule, validate_route_rule, RouteMatchKind, RouteRule};
use crate::storage::store::routes::RouteRuleStore;
use crate::storage::store::settings::AppSettings;
use crate::storage::store::settings_v2::AppSettingsV2;
use crate::storage::tests::TempDir;

#[test]
fn settings_and_profile_store_round_trip() {
    let dir = TempDir::new("profiles");
    let path = dir.path().join("profiles.wal");
    assert!(!AppSettings::default().kill_switch);
    assert_eq!(AppSettings::default().custom_sub_ua, crate::protocol::sub::DEFAULT_SUB_UA);
    assert!(AppSettings { custom_sub_ua: "Happ/\u{00E9}".into(), ..Default::default() }.validate().is_err());

    let custom = AppSettings {
        tun_mode: true, kill_switch: true, dpi_bypass: false, socks_port: 10880, http_port: 10881,
        pq_rekey_packets: 128_000, custom_sub_ua: "new_hpw-test/1.0".into(), auto_update_core: true,
    };
    assert_eq!(AppSettings::decode(&custom.encode().unwrap()).unwrap(), custom);
    let mut p = ServerProfile::new(ProxyKind::Vless, "edge.example.com".into(), 443);
    (p.name, p.uuid_or_user, p.security) = ("Frankfurt-PQ".into(), "11111111-2222-3333-4444-555555555555".into(), "reality".into());
    p.push_extra("flow", "xtls-rprx-vision");
    let meta = SubscriptionMeta {
        upload: 100, download: 900, total: 10_000, expire: 1_900_000_000,
        profile_title: Some("Primary Sub".into()), update_interval_hours: Some(12),
        web_page_url: Some("https://example.org".into()), announce: Some("PQ ready".into()),
        theme_url: Some("https://cdn.example.org/theme.css".into()), ..Default::default()
    };
    let id = {
        let mut store = ProfileStore::open(&path).unwrap();
        store.save_settings(custom.clone()).unwrap();
        let id = store.upsert_profile(p).unwrap();
        store.upsert_subscription("main", "https://sub.example/list", meta.clone()).unwrap();
        assert!(store.find_by_tag("frankfurt-pq").is_some());
        store.force_wal_exhausted_for_test();
        assert!(store.remove_profile(&id).is_err() && store.get_profile(&id).unwrap().uuid_or_user.len() == 36);
        assert!(store.remove_subscription("main").is_err() && store.get_subscription("main").is_some());
        store.compact().unwrap();
        id
    };
    let mut reopened = ProfileStore::open(&path).unwrap();
    assert_eq!((reopened.settings(), reopened.has_settings_v2()), (&custom, false));
    assert_eq!(reopened.get_profile(&id).unwrap().get_extra("flow"), Some("xtls-rprx-vision"));
    assert_eq!(reopened.get_subscription("main").unwrap().meta, meta);
    assert_eq!((reopened.remove_profile("missing").unwrap(), reopened.remove_profile(&id).unwrap()), (false, true));
}

#[test]
fn settings_v2_wal_roundtrip_compat_and_validation() {
    let dir = TempDir::new("settings_v2");
    let path = dir.path().join("profiles.wal");
    let v2 = AppSettingsV2 {
        routing_preset: "blocked".into(), lan_direct: false, provider_routing: false, ipv6: true,
        dns_servers: "https://1.1.1.1/dns-query\nhttps+local://dns.google/dns-query\n8.8.8.8".into(),
        dns_mode: "both".into(), mtu: 1420, allow_lan: true, log_level: "info".into(),
        dpi_frag_packets: "1-3,5-7".into(), dpi_frag_length: "50-100".into(), dpi_frag_interval: "5-10".into(),
        dpi_noise: true, mux: true, mux_concurrency: 16, custom_sub_ua: "Happ/5.0".into(), v2_persisted: false,
    };
    assert_eq!(AppSettingsV2::decode(&v2.encode().unwrap()).unwrap(), v2);
    {
        let mut store = ProfileStore::open(&path).unwrap();
        store.save_settings(AppSettings::default()).unwrap();
        store.save_settings_v2(v2).unwrap();
        store.compact().unwrap();
    }
    let loaded = ProfileStore::open(&path).unwrap().settings_v2().unwrap().clone();
    assert!(loaded.v2_persisted && loaded.routing_preset == "blocked" && loaded.mtu == 1420 && loaded.mux);

    for bad_dns in ["http://1.1.1.1/dns-query", "https://127.0.0.1/dns-query", "https+local://[::1]/dns-query", "tcp://127.0.0.1:53", "quic://dns.google", "tls://1.1.1.1", "localhost", "169.254.169.254", "fakedns", "10.0.0.1"] {
        assert!(AppSettingsV2 { dns_servers: bad_dns.into(), ..Default::default() }.validate().is_err(), "dns: {bad_dns}");
    }
    for bad_dpi in ["", "-", "200-100", "1-2-3", ",,,", "1,", "100;rm"] {
        assert!(AppSettingsV2 { dpi_frag_packets: bad_dpi.into(), ..Default::default() }.validate().is_err(), "pkt: {bad_dpi}");
        assert!(AppSettingsV2 { dpi_frag_length: bad_dpi.into(), ..Default::default() }.validate().is_err(), "len: {bad_dpi}");
    }
    for bad in [
        AppSettingsV2 { routing_preset: "invalid".into(), ..Default::default() },
        AppSettingsV2 { dns_mode: "dual".into(), ..Default::default() },
        AppSettingsV2 { mtu: 1200, ..Default::default() },
        AppSettingsV2 { log_level: "trace".into(), ..Default::default() },
        AppSettingsV2 { mux_concurrency: 0, ..Default::default() },
        AppSettingsV2 { custom_sub_ua: "bad\nua".into(), ..Default::default() },
        AppSettingsV2 { custom_sub_ua: "ua\u{202E}".into(), ..Default::default() },
    ] { assert!(bad.validate().is_err(), "expected validation failure: {bad:?}"); }
}

#[test]
fn route_rule_store_persists_and_rejects_bad_patterns() {
    let dir = TempDir::new("routes");
    let path = dir.path().join("routes.wal");
    for bad in ["bad domain.com", "evil\"quote.com", "a\\b.com", "tick`s.com", "tab\t.com"] {
        assert!(validate_route_rule(RouteMatchKind::DomainSuffix, bad).is_err());
    }
    for bad in ["a\"b.exe", "a'b.exe", "c:\\xray.exe", "a`b.exe", "x\u{202E}.exe", "x\u{0085}.exe"] {
        assert!(validate_route_rule(RouteMatchKind::Process, bad).is_err(), "proc: {bad:?}");
    }
    let trimmed_rule = RouteRule { id: 1, match_kind: RouteMatchKind::Process, pattern: "  steam.exe  ".into(), action: RouteAction::Direct };
    assert_eq!(decode_route_rule(&encode_route_rule(&trimmed_rule).unwrap()).unwrap().pattern, "steam.exe");
    {
        let mut store = RouteRuleStore::open(&path).unwrap();
        let r1 = store.add_rule(RouteMatchKind::DomainSuffix, "local.corp", RouteAction::Direct).unwrap();
        store.add_rule(RouteMatchKind::DomainExact, "ads.bad.example", RouteAction::Block).unwrap();
        store.add_rule(RouteMatchKind::CidrV4, "203.0.113.0/24", RouteAction::Direct).unwrap();
        store.add_rule(RouteMatchKind::Process, "steam.exe", RouteAction::Direct).unwrap();
        store.force_wal_exhausted_for_test();
        assert!(store.remove_rule(r1).is_err() && store.get_rule(r1).is_some());
        store.compact().unwrap();
    }
    let store = RouteRuleStore::open(&path).unwrap();
    assert_eq!(store.len(), 4);
    let mut engine = RoutingEngine::new();
    store.apply_to_engine(&mut engine);
    assert_eq!(engine.decide(&RouteContext { domain: Some("git.local.corp"), ..Default::default() }), RouteAction::Direct);
    assert_eq!(engine.decide(&RouteContext { domain: Some("ads.bad.example"), ..Default::default() }), RouteAction::Block);
    assert_eq!(engine.decide(&RouteContext { dst_ip_v4: Some([203, 0, 113, 7]), ..Default::default() }), RouteAction::Direct);
    assert_eq!(engine.decide(&RouteContext { process_name: Some("STEAM.EXE"), ..Default::default() }), RouteAction::Direct);
}

fn pb_code_list(codes: &[&str]) -> Vec<u8> {
    codes.iter().flat_map(|c| {
        let mut e = vec![0x0A, c.len() as u8]; e.extend_from_slice(c.as_bytes());
        let mut r = vec![0x0A, e.len() as u8]; r.extend_from_slice(&e); r
    }).collect()
}

#[test]
fn geodata_caps_probes_categories_and_asset_dir_fallback() {
    let dir = TempDir::new("geodata_caps");
    let (core_dir, geo_dir, slim_dir) = (dir.path().join("core"), dir.path().join("geodata"), dir.path().join("slim"));
    for d in [&core_dir, &geo_dir, &slim_dir] { std::fs::create_dir_all(d).unwrap(); }
    let fake_xray = core_dir.join("xray.exe");
    std::fs::write(&fake_xray, b"stub").unwrap();
    std::fs::write(geo_dir.join("geoip.dat"), pb_code_list(&["RU", "TELEGRAM", "BLACKLIST-RU"])).unwrap();
    std::fs::write(geo_dir.join("geosite.dat"), pb_code_list(&["CATEGORY-RU", "TELEGRAM", "BLOCKED-IN-RU"])).unwrap();
    let caps = detect_geodata_caps(Some(&fake_xray), Some(dir.path()));
    assert_eq!(caps.asset_dir.as_deref(), Some(geo_dir.as_path()));
    assert!(caps.supports_ru_direct() && caps.supports_blocked_ru() && caps.has_geoip_telegram && caps.has_geosite_telegram);
    std::fs::write(slim_dir.join("geoip.dat"), pb_code_list(&["RU"])).unwrap();
    std::fs::write(slim_dir.join("geosite.dat"), pb_code_list(&["CATEGORY-RU"])).unwrap();
    let slim = probe_geodata_dir(&slim_dir);
    assert!(slim.supports_ru_direct() && !slim.supports_blocked_ru() && !slim.has_geoip_telegram);
}
