//! Unit tests for `AppSettings`, `ProfileStore`, and `RouteRuleStore` WAL persistence.

use crate::protocol::{ProxyKind, ServerProfile, SubscriptionMeta};
use crate::routing::{RouteAction, RouteContext, RoutingEngine};
use crate::storage::store::profiles::ProfileStore;
use crate::storage::store::route_codec::RouteMatchKind;
use crate::storage::store::routes::RouteRuleStore;
use crate::storage::store::settings::AppSettings;
use crate::storage::tests::TempDir;

#[test]
fn settings_and_profile_store_round_trip() {
    let dir = TempDir::new("profiles");
    let path = dir.path().join("profiles.wal");
    assert_eq!(AppSettings::default().custom_sub_ua, crate::protocol::sub::DEFAULT_SUB_UA);
    assert_eq!(AppSettings::default().custom_sub_ua, "Happ/4.8.11");

    let custom = AppSettings {
        tun_mode: true,
        kill_switch: true,
        dpi_bypass: false,
        socks_port: 10880,
        http_port: 10881,
        pq_rekey_packets: 128_000,
        custom_sub_ua: "new_hpw-test/1.0".into(),
        auto_update_core: true,
    };
    let enc = custom.encode().expect("encode settings");
    assert_eq!(AppSettings::decode(&enc).expect("decode settings"), custom);

    let mut p = ServerProfile::new(ProxyKind::Vless, "edge.example.com".into(), 443);
    p.name = "Frankfurt-PQ".into();
    p.uuid_or_user = "11111111-2222-3333-4444-555555555555".into();
    p.security = "reality".into();
    p.pbk = "PublicKeyBase64Url".into();
    p.sid = "a1b2c3d4".into();
    p.push_extra("flow", "xtls-rprx-vision");

    let meta = SubscriptionMeta {
        upload: 100,
        download: 900,
        total: 10_000,
        expire: 1_900_000_000,
        profile_title: Some("Primary Sub".into()),
        update_interval_hours: Some(12),
        support_url: None,
        web_page_url: Some("https://example.org".into()),
        announce: Some("PQ ready".into()),
        theme_url: Some("https://cdn.example.org/theme.css".into()),
        ..Default::default()
    };

    let id = {
        let mut store = ProfileStore::open(&path).expect("open store");
        store.save_settings(custom.clone()).expect("save settings");
        let id = store.upsert_profile(p).expect("upsert profile");
        store.upsert_subscription("main", "https://sub.example/list", meta.clone()).expect("sub");
        assert!(store.find_by_tag("frankfurt-pq").is_some());
        store.compact().expect("compact store");
        id
    };

    let reopened = ProfileStore::open(&path).expect("reopen store");
    assert_eq!(reopened.settings(), &custom);
    let loaded = reopened.get_profile(&id).expect("loaded profile");
    assert_eq!(loaded.name, "Frankfurt-PQ");
    assert_eq!(loaded.get_extra("flow"), Some("xtls-rprx-vision"));
    assert_eq!(reopened.get_subscription("main").expect("sub").meta, meta);
}

#[test]
fn route_rule_store_persists_and_hydrates_routing_engine() {
    let dir = TempDir::new("routes");
    let path = dir.path().join("routes.wal");

    {
        let mut store = RouteRuleStore::open(&path).expect("open route store");
        let r1 = store
            .add_rule(RouteMatchKind::DomainSuffix, "local.corp", RouteAction::Direct)
            .expect("add domain rule");
        store
            .add_rule(RouteMatchKind::DomainExact, "ads.bad.example", RouteAction::Block)
            .expect("add block rule");
        store
            .add_rule(RouteMatchKind::CidrV4, "203.0.113.0/24", RouteAction::Direct)
            .expect("add cidr rule");
        store
            .add_rule(RouteMatchKind::Process, "steam.exe", RouteAction::Direct)
            .expect("add process rule");
        assert!(store.get_rule(r1).is_some());
        store.compact().expect("compact routes");
    }

    let store = RouteRuleStore::open(&path).expect("reopen route store");
    assert_eq!(store.len(), 4);

    let mut engine = RoutingEngine::new();
    store.apply_to_engine(&mut engine);

    assert_eq!(
        engine.decide(&RouteContext { domain: Some("git.local.corp"), ..Default::default() }),
        RouteAction::Direct
    );
    assert_eq!(
        engine.decide(&RouteContext { domain: Some("ads.bad.example"), ..Default::default() }),
        RouteAction::Block
    );
    assert_eq!(
        engine.decide(&RouteContext { dst_ip_v4: Some([203, 0, 113, 7]), ..Default::default() }),
        RouteAction::Direct
    );
    assert_eq!(
        engine.decide(&RouteContext { process_name: Some("STEAM.EXE"), ..Default::default() }),
        RouteAction::Direct
    );
}
