//! Unit tests for `UiSettingsDto`, `validate_external_url`, and `ProfileSummary.sub_tag`.

use new_hpw::ipc::commands::RedactedProfile;
use new_hpw::protocol::{ProxyKind, ServerProfile};

use crate::commands::dto::{ProfileSummary, RouteRuleDto, UiSettingsDto};
use crate::commands::tools::validate_external_url;

#[test]
fn ui_settings_defaults_are_valid_and_camel_case() {
    let cfg = UiSettingsDto::default();
    assert!(cfg.validate().is_ok());
    assert_eq!(cfg.mode, "proxy");
    assert!(cfg.kill_switch);
    assert_eq!((cfg.socks_port, cfg.http_port), (10808, 10809));
    assert_eq!(cfg.mtu, 1500);
    assert_eq!(cfg.rekey, 65_536);
    assert_eq!(cfg.user_agent, "Happ/4.8.11");
    assert_eq!(cfg.theme, "system");
    assert_eq!(cfg.accent, "goldapple");

    let json = serde_json::to_string(&cfg).expect("serialize UiSettingsDto");
    assert!(json.contains(r#""killSwitch":true"#));
    assert!(json.contains(r#""socksPort":10808"#));
    assert!(json.contains(r#""httpPort":10809"#));
    assert!(json.contains(r#""userAgent":"Happ/4.8.11""#));
    assert!(json.contains(r#""routingPreset":"ru-direct""#));

    let roundtrip: UiSettingsDto = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(roundtrip, cfg);

    // Partial JSON fills missing fields from Default.
    let partial: UiSettingsDto = serde_json::from_str(r#"{"mode":"tun","mtu":1420}"#).unwrap();
    assert_eq!(partial.mode, "tun");
    assert_eq!(partial.mtu, 1420);
    assert_eq!(partial.socks_port, 10808);
}

#[test]
fn ui_settings_validation_rejects_bad_ports_mtu_rekey_loglevel_and_ua() {
    let mut s = UiSettingsDto::default();
    s.http_port = s.socks_port;
    assert!(s.validate().is_err(), "port collision must fail");

    let mut s = UiSettingsDto::default();
    s.socks_port = 0;
    assert!(s.validate().is_err(), "port 0 must fail");

    let mut s = UiSettingsDto::default();
    s.mtu = 1279;
    assert!(s.validate().is_err(), "MTU < 1280 must fail");
    s.mtu = 9001;
    assert!(s.validate().is_err(), "MTU > 9000 must fail");

    let mut s = UiSettingsDto::default();
    s.rekey = 512;
    assert!(s.validate().is_err(), "rekey < 1024 must fail");

    let mut s = UiSettingsDto::default();
    s.probe_interval = 5;
    assert!(s.validate().is_err(), "probe_interval < 10 must fail");

    let mut s = UiSettingsDto::default();
    s.mux_concurrency = 0;
    assert!(s.validate().is_err(), "mux_concurrency == 0 must fail");

    let mut s = UiSettingsDto::default();
    s.log_level = "trace".to_owned();
    assert!(s.validate().is_err(), "unknown log_level must fail");

    let mut s = UiSettingsDto::default();
    s.user_agent = "Happ/4.8.11\r\nX-Evil: 1".to_owned();
    assert!(s.validate().is_err(), "control char in UA must fail");

    let mut s = UiSettingsDto::default();
    s.mode = "invalid".to_owned();
    assert!(s.validate().is_err(), "invalid mode must fail");
}

#[test]
fn external_url_validator_allows_https_and_tg_and_blocks_unsafe_schemes() {
    for ok in [
        "https://example.com/support",
        "https://sub.provider.net/docs?lang=ru#faq",
        "tg://resolve?domain=contextvpn_support",
    ] {
        assert_eq!(validate_external_url(ok).expect("valid url"), ok);
    }

    for bad in [
        "",
        "http://example.com",
        "file:///C:/Windows/System32/calc.exe",
        "javascript:alert(1)",
        "https://",
        "tg://",
        "https://example.com/a&calc.exe",
        "https://example.com/a|whoami",
        "https://example.com/a;rm",
        "https://example.com/a`id`",
        "https://example.com/a$(id)",
        "https://example.com/space here",
        "https://example.com/\"quote\"",
        "https://example.com/\\backslash",
    ] {
        assert!(validate_external_url(bad).is_err(), "must reject {bad}");
    }
}

#[test]
fn profile_summary_exposes_sub_tag_from_store_and_ipc() {
    let mut prof = ServerProfile::new(ProxyKind::Vless, "de.example.net".into(), 443);
    prof.push_extra("sub_tag", "Context-Main");
    let local_dto = ProfileSummary::from_server_profile(&prof);
    assert_eq!(local_dto.sub_tag, "Context-Main");
    let json = serde_json::to_string(&local_dto).expect("serialize");
    assert!(json.contains(r#""subTag":"Context-Main""#));

    let redacted = RedactedProfile {
        id: "p1".into(), name: "DE-1".into(), kind: "vless".into(),
        host: "de.example.net".into(), port: 443, security: "reality".into(),
        balancers_count: 0, balancer_types: String::new(), outbounds_count: 1,
        sub_tag: "Context-Main".into(),
    };
    let ipc_dto = ProfileSummary::from_redacted(redacted);
    assert_eq!(ipc_dto.sub_tag, "Context-Main");

    let rule: RouteRuleDto = serde_json::from_str(
        r#"{"matchExpr":"ru","kind":"domain","action":"direct"}"#,
    ).unwrap();
    assert_eq!((rule.match_expr.as_str(), rule.kind.as_str(), rule.action.as_str()), ("ru", "domain", "direct"));
}
