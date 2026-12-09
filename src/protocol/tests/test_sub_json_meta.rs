//! Unit tests for extended `SubscriptionMeta` headers, Happ/Xray JSON
//! subscription body auto-detection, and `JsonVal::Float` round-tripping.

use crate::ipc::wire::json_mini::{parse_json, try_to_json_string, JsonVal};
use crate::protocol::{
    encode_base64, parse_subscription_body, parse_subscription_body_stats, ProxyKind,
    SubscriptionMeta,
};

#[test]
fn subscription_meta_parses_all_happ_and_custom_headers() {
    let title = format!("base64:{}", encode_base64("⚡ Catalyc VPN".as_bytes()));
    let announce = format!("base64:{}", encode_base64("🚀 Обновление · Готово!".as_bytes()));
    let meta = SubscriptionMeta::parse_from_headers([
        ("Subscription-Userinfo", "upload=1024; download=4096; total=1048576; expire=1900000000"),
        ("Profile-Title", title.as_str()),
        ("Announce", announce.as_str()),
        ("Announce-Url", "https://t.me/catalyc_news"),
        ("Support-Url", "https://t.me/catalyc_support"),
        ("Profile-Web-Page-Url", "https://catalyc.example/panel"),
        ("Profile-Update-Interval", "6"),
        ("Profile-Theme-Url", "https://cdn.catalyc.example/theme.json"),
        ("Profile-Icon-Url", "https://cdn.catalyc.example/icon.png"),
        ("Refill-Url", "https://pay.catalyc.example/refill"),
        ("Routing", "happ://routing/onadd/eyJydWxlcyI6W119"),
        ("Content-Disposition", "attachment; filename*=UTF-8''Catalyc%20VPN.txt"),
        ("Profile-Hwid-Required", "true"),
        ("Hide-Settings", "1"),
        ("X-Provider-Id", "catalyc-01"),
        ("Happ-Custom", "split-v2"),
    ]);
    assert_eq!((meta.upload, meta.download, meta.total, meta.expire), (1024, 4096, 1048576, 1900000000));
    assert_eq!(meta.profile_title.as_deref(), Some("⚡ Catalyc VPN"));
    assert_eq!(meta.display_title(), Some("⚡ Catalyc VPN"));
    assert_eq!(meta.announce.as_deref(), Some("🚀 Обновление · Готово!"));
    assert_eq!(meta.announce_url.as_deref(), Some("https://t.me/catalyc_news"));
    assert_eq!(meta.support_url.as_deref(), Some("https://t.me/catalyc_support"));
    assert_eq!(meta.web_page_url.as_deref(), Some("https://catalyc.example/panel"));
    assert_eq!(meta.update_interval_hours, Some(6));
    assert_eq!(meta.theme_url.as_deref(), Some("https://cdn.catalyc.example/theme.json"));
    assert_eq!(meta.profile_icon_url.as_deref(), Some("https://cdn.catalyc.example/icon.png"));
    assert_eq!(meta.renew_url.as_deref(), Some("https://pay.catalyc.example/refill"));
    assert_eq!(meta.routing_url.as_deref(), Some("happ://routing/onadd/eyJydWxlcyI6W119"));
    assert_eq!(meta.content_disposition_name.as_deref(), Some("Catalyc VPN.txt"));
    assert!(meta.hwid_required && meta.hide_settings);
    assert_eq!(meta.extra_headers, vec![
        ("x-provider-id".into(), "catalyc-01".into()),
        ("happ-custom".into(), "split-v2".into()),
    ]);
    let renew = SubscriptionMeta::parse_from_headers([("Renew-Url", "https://pay.example/renew")]);
    assert_eq!(renew.renew_url.as_deref(), Some("https://pay.example/renew"));
}

#[test]
fn subscription_meta_rejects_unsafe_urls_and_crlf_injections() {
    let meta = SubscriptionMeta::parse_from_headers([
        ("Support-Url", "javascript:alert(1)"),
        ("Profile-Web-Page-Url", "file:///etc/passwd"),
        ("Announce-Url", "https://ok.example/a\r\nX-Injected: 1"),
        ("Profile-Theme-Url", "http://insecure.example/theme.json"),
        ("Profile-Icon-Url", "http://insecure.example/icon.png"),
        ("Renew-Url", "javascript:void(0)"),
        ("Routing", "happ://routing/ok\r\nInjected: bad"),
        ("Content-Disposition", "attachment; filename=\"safe\r\nname.txt\""),
        ("X-Provider-Id", "clean\r\nInjected"),
    ]);
    assert!(meta.support_url.is_none() && meta.web_page_url.is_none() && meta.announce_url.is_none());
    assert!(meta.theme_url.is_none() && meta.profile_icon_url.is_none() && meta.renew_url.is_none());
    assert!(meta.routing_url.is_none());
    assert_eq!(meta.content_disposition_name.as_deref(), Some("safename.txt"));
    assert_eq!(meta.extra_headers, vec![("x-provider-id".into(), "cleanInjected".into())]);
}

#[test]
fn parse_subscription_body_happ_json_array_single_and_base64() {
    let happ_item = r#"{
        "remarks": "⚡ Catalyc VPN · Авто",
        "dns": {"servers": ["https://1.1.1.1/dns-query"]},
        "burstObservatory": {"subjectSelector": ["proxy-"], "pingConfig": {"destination": "https://www.gstatic.com/generate_204", "interval": "30s"}},
        "outbounds": [
            {"tag": "proxy-nl", "protocol": "vless",
             "settings": {"vnext": [{"address": "edge1.catalyc.example", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555555"}]}]},
             "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "www.microsoft.com"}}},
            {"tag": "to-others", "protocol": "loopback", "settings": {"inboundTag": "socks"}},
            {"tag": "frag-direct", "protocol": "freedom", "settings": {"fragment": {"packets": "tlshello", "length": "10-20", "interval": "10"}}}
        ],
        "routing": {
            "balancers": [
                {"tag": "bal-ping", "selector": ["proxy-"], "strategy": {"type": "leastPing"}},
                {"tag": "bal-load", "selector": ["proxy-"], "strategy": {"type": "leastLoad", "settings": {"expected": 2, "maxRTT": "500ms", "tolerance": 0.2, "baselines": ["1s"], "costs": [{"regexp": false, "match": "proxy-nl", "value": 0.5}]}}}
            ],
            "rules": [{"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "to-others"}]
        }
    }"#;
    let second_item = r#"{
        "remarks": "Germany Direct",
        "outbounds": [{"tag": "de-1", "protocol": "trojan", "settings": {"servers": [{"address": "de.catalyc.example", "port": 8443, "password": "pw"}]}, "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "de.catalyc.example"}}}]
    }"#;
    let array_body = format!("[{happ_item},{second_item}]");

    let (profiles, skipped) = parse_subscription_body_stats(array_body.as_bytes());
    assert_eq!((profiles.len(), skipped), (2, 0));
    assert_eq!(profiles[0].kind, ProxyKind::XrayJson);
    assert_eq!(profiles[1].kind, ProxyKind::XrayJson);
    assert_ne!(profiles[0].id, profiles[1].id);
    assert_eq!(profiles[0].name, "⚡ Catalyc VPN · Авто");
    assert_eq!((profiles[0].host.as_str(), profiles[0].port), ("edge1.catalyc.example", 443));
    assert_eq!((profiles[0].security.as_str(), profiles[0].sni.as_str()), ("reality", "www.microsoft.com"));
    assert_eq!(profiles[0].get_extra("balancers_count"), Some("2"));
    assert_eq!(profiles[0].get_extra("balancer_types"), Some("leastPing,leastLoad"));
    assert_eq!(profiles[0].get_extra("observatory"), Some("burst"));
    assert_eq!(profiles[0].get_extra("has_fragment"), Some("true"));
    assert_eq!(profiles[0].get_extra("has_dns"), Some("true"));
    assert!(profiles[0].get_extra("xray_json").unwrap().contains("\"tolerance\":0.2"));
    assert_eq!((profiles[1].name.as_str(), profiles[1].host.as_str(), profiles[1].port), ("Germany Direct", "de.catalyc.example", 8443));

    let single = parse_subscription_body(second_item.as_bytes());
    assert_eq!(single.len(), 1);
    assert_eq!(single[0], profiles[1]);

    let b64_array = encode_base64(array_body.as_bytes());
    assert_eq!(parse_subscription_body(b64_array.as_bytes()), profiles);
}

#[test]
fn json_val_float_roundtrip_and_invalid_number_rejection() {
    let parsed = parse_json(r#"{"tol":0.2,"neg":-1.5e2,"zero":0.0,"int":42}"#).expect("parse float json");
    assert_eq!(parsed.get("tol"), Some(&JsonVal::Float("0.2".into())));
    assert_eq!(parsed.get("neg"), Some(&JsonVal::Float("-1.5e2".into())));
    assert_eq!(parsed.get("zero"), Some(&JsonVal::Float("0.0".into())));
    assert_eq!(parsed.get("tol").and_then(JsonVal::as_f64), Some(0.2));
    assert_eq!(parsed.get("neg").and_then(JsonVal::as_f64), Some(-150.0));
    assert_eq!(parsed.get("int").and_then(JsonVal::as_f64), Some(42.0));
    let ser = try_to_json_string(&parsed).expect("serialize floats");
    assert_eq!(ser, r#"{"tol":0.2,"neg":-1.5e2,"zero":0.0,"int":42}"#);
    assert_eq!(parse_json(&ser).expect("reparse"), parsed);
    for bad in ["01.2", "1.", ".5", "1e", "1e+", "-01.0"] {
        assert!(parse_json(bad).is_err(), "expected float parse err for '{bad}'");
    }
}
