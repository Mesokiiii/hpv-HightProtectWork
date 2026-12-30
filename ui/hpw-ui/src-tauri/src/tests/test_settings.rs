//! Unit tests for `UiSettingsDto`, language/probe/URL/proxy guards, and `ProfileSummary`.

use new_hpw::ipc::commands::RedactedProfile;
use new_hpw::protocol::{ProxyKind, ServerProfile};
use new_hpw::storage::store::settings_v2::AppSettingsV2;

use crate::commands::dto::{ProfileSummary, RouteRuleDto, UiSettingsDto};
use crate::commands::settings::settings_routes::escape_desktop_exec;
use crate::commands::tools::validate_external_url;
use crate::commands::vpn::{validate_loopback_host_port, validate_profile_id};

#[test]
fn ui_settings_defaults_are_valid_and_camel_case() {
    let cfg = UiSettingsDto::default();
    assert!(cfg.validate().is_ok());
    assert_eq!((cfg.mode.as_str(), cfg.kill_switch, cfg.auto_update), ("proxy", false, false));
    assert!(cfg.show_ru_bypass_toggle);
    assert_eq!((cfg.socks_port, cfg.http_port, cfg.mtu, cfg.rekey), (10808, 10809, 1500, 65_536));
    assert_eq!((cfg.user_agent.as_str(), cfg.theme.as_str(), cfg.accent.as_str()), ("Happ/4.8.11", "system", "goldapple"));

    let json = serde_json::to_string(&cfg).expect("serialize UiSettingsDto");
    assert!(json.contains(r#""showRuBypassToggle":true"#));
    assert!(json.contains(r#""autoUpdate":false"#));
    assert!(json.contains(r#""socksPort":10808"#));
    assert!(json.contains(r#""routingPreset":"ru-direct""#));

    let roundtrip: UiSettingsDto = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(roundtrip, cfg);

    let partial: UiSettingsDto = serde_json::from_str(r#"{"mode":"tun","mtu":1420}"#).unwrap();
    assert!(partial.show_ru_bypass_toggle);
    assert_eq!((partial.mode.as_str(), partial.mtu, partial.socks_port), ("tun", 1420, 10808));
}

#[test]
fn ui_settings_language_normalization_and_validation() {
    for (input, expected) in [("ru", "ru"), ("en", "en"), ("zh", "zh-CN"), ("zh-cn", "zh-CN"), ("zh-CN", "zh-CN")] {
        let mut s = UiSettingsDto { language: input.into(), ..UiSettingsDto::default() };
        assert!(s.validate().is_ok(), "must accept {input}");
        s.normalize_language().expect("normalize");
        assert_eq!(s.language, expected);
    }
    for bad in ["fr", "de", "zh-TW", ""] {
        let mut s = UiSettingsDto { language: bad.into(), ..UiSettingsDto::default() };
        assert!(s.validate().is_err(), "must reject {bad}");
        assert!(s.normalize_language().is_err(), "must reject {bad}");
    }
}

#[test]
fn ui_settings_v2_conversion_roundtrip_preserves_all_fields() {
    let src = UiSettingsDto {
        routing_preset: "blocked".into(), lan_direct: false, provider_routing: false, ipv6: true,
        dns: "https://9.9.9.9/dns-query".into(), dns_mode: "both".into(), mtu: 1420,
        allow_lan: true, log_level: "debug".into(), frag_packets: "1-3".into(),
        frag_length: "50-100".into(), frag_interval: "5-15".into(), noise: true,
        mux: true, mux_concurrency: 16, user_agent: "CustomAgent/2.0".into(),
        ..UiSettingsDto::default()
    };
    assert!(src.validate().is_ok());
    let encoded = src.to_app_settings_v2().encode().expect("encode v2");
    let decoded = AppSettingsV2::decode(&encoded).expect("decode v2");
    let mut dst = UiSettingsDto::default();
    dst.merge_from_store_v2(&decoded);
    assert_eq!(dst.routing_preset, src.routing_preset);
    assert_eq!((dst.lan_direct, dst.provider_routing, dst.ipv6), (false, false, true));
    assert_eq!((dst.dns, dst.dns_mode, dst.mtu, dst.allow_lan), (src.dns, src.dns_mode, 1420, true));
    assert_eq!((dst.log_level, dst.frag_packets, dst.frag_length, dst.frag_interval), (src.log_level, src.frag_packets, src.frag_length, src.frag_interval));
    assert_eq!((dst.noise, dst.mux, dst.mux_concurrency, dst.user_agent), (true, true, 16, src.user_agent));
}

#[test]
fn ui_settings_validation_rejects_bad_values_and_probe_url() {
    let mut s = UiSettingsDto::default();
    s.http_port = s.socks_port;
    assert!(s.validate().is_err());
    s = UiSettingsDto { socks_port: 0, ..UiSettingsDto::default() };
    assert!(s.validate().is_err());
    s = UiSettingsDto { mtu: 1279, ..UiSettingsDto::default() };
    assert!(s.validate().is_err());
    s = UiSettingsDto { mtu: 9001, ..UiSettingsDto::default() };
    assert!(s.validate().is_err());
    s = UiSettingsDto { rekey: 512, ..UiSettingsDto::default() };
    assert!(s.validate().is_err());
    s = UiSettingsDto { probe_url: "http://127.0.0.1/ping".into(), ..UiSettingsDto::default() };
    assert!(s.validate().is_err());
    s = UiSettingsDto { probe_url: "file:///etc/passwd".into(), ..UiSettingsDto::default() };
    assert!(s.validate().is_err());
    s = UiSettingsDto { probe_interval: 5, ..UiSettingsDto::default() };
    assert!(s.validate().is_err());
    s = UiSettingsDto { mux_concurrency: 0, ..UiSettingsDto::default() };
    assert!(s.validate().is_err());
    s = UiSettingsDto { log_level: "trace".into(), ..UiSettingsDto::default() };
    assert!(s.validate().is_err());
    s = UiSettingsDto { user_agent: "Happ/4.8.11\r\nX-Evil: 1".into(), ..UiSettingsDto::default() };
    assert!(s.validate().is_err());
    s = UiSettingsDto { mode: "invalid".into(), ..UiSettingsDto::default() };
    assert!(s.validate().is_err());
}

#[test]
fn external_url_proxy_profile_and_desktop_exec_guards() {
    for ok in [
        "https://example.com/support",
        "https://sub.provider.net/docs?lang=ru#faq",
        "tg://resolve?domain=contextvpn_support",
    ] {
        assert_eq!(validate_external_url(ok).expect("valid url"), ok);
    }
    for bad in [
        "", "http://example.com", "https://user@example.com/a", "file:///C:/Windows/System32/calc.exe",
        "javascript:alert(1)", "https://", "tg://", "https://example.com/a&calc.exe",
        "https://example.com/a|whoami", "https://example.com/a;rm", "https://example.com/a`id`",
        "https://example.com/a$(id)", "https://example.com/space here", "https://example.com/\"quote\"",
        "https://example.com/\\backslash",
    ] {
        assert!(validate_external_url(bad).is_err(), "must reject {bad}");
    }
    assert!(validate_loopback_host_port("127.0.0.1:10809").is_ok());
    assert!(validate_loopback_host_port("[::1]:10809").is_ok());
    assert!(validate_loopback_host_port("localhost:10809").is_ok());
    assert!(validate_loopback_host_port("0.0.0.0:10809").is_err());
    assert!(validate_loopback_host_port("192.168.1.1:10809").is_err());
    assert!(validate_profile_id("").is_err());
    assert!(validate_profile_id("bad\nid").is_err());
    assert_eq!(escape_desktop_exec(r#"/opt/a%b"c\d`e$f"#), r#"/opt/a%%b\"c\\d\`e\$f"#);
}

#[test]
fn profile_summary_exposes_sub_tag_from_store_and_ipc() {
    let mut prof = ServerProfile::new(ProxyKind::Vless, "de.example.net".into(), 443);
    prof.push_extra("sub_tag", "Context-Main");
    let local_dto = ProfileSummary::from_server_profile(&prof);
    assert!(serde_json::to_string(&local_dto).unwrap().contains(r#""subTag":"Context-Main""#));
    let dto_ipc = ProfileSummary::from_redacted(RedactedProfile {
        id: "p1".into(), name: "DE-1".into(), kind: "vless".into(),
        host: "de.example.net".into(), port: 443, security: "reality".into(),
        balancers_count: 0, balancer_types: String::new(), outbounds_count: 1,
        sub_tag: "Context-Main".into(),
    });
    assert_eq!(dto_ipc.sub_tag, "Context-Main");
    let rule: RouteRuleDto = serde_json::from_str(r#"{"matchExpr":"ru","kind":"domain","action":"direct"}"#).unwrap();
    assert_eq!((rule.match_expr.as_str(), rule.kind.as_str(), rule.action.as_str()), ("ru", "domain", "direct"));
}
