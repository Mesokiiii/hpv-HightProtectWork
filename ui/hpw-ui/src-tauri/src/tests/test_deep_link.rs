//! Unit tests for deep-link parsing, redaction, CLI launch config, and DTO serialization.

use new_hpw::ipc::commands::{RedactedProfile, RedactedSubscription};
use new_hpw::protocol::{ProxyKind, ServerProfile, SubscriptionMeta};
use new_hpw::storage::SubscriptionEntry;
use new_hpw::updater::pipeline::{UpdateStage, VerifiedUpdateInfo};

use crate::commands::dto::{PqUpdatePayload, ProfileSummary, SubscriptionDto, ThemeAssetInput};
use crate::daemon_spawn::validate_session_id;
use crate::deep_link::{extract_uri_from_argv, parse_pending_import, MAX_DEEP_LINK_BYTES};
use crate::ipc_client::parse_launch_config;
use crate::state::format_theme_name;

#[test]
fn deep_link_parses_vless_and_redacts_preview_dto() {
    let secret = "11111111-2222-3333-4444-555555555555";
    let raw = format!("vless://{secret}@vpn.example.net:443?security=reality&sni=example.com#Frankfurt-PQ");
    let parsed = parse_pending_import(&raw).expect("valid vless");
    assert_eq!((parsed.scheme.as_str(), parsed.host.as_str(), parsed.port), ("vless", "vpn.example.net", 443));
    assert_eq!((parsed.security.as_str(), parsed.name.as_str(), parsed.is_subscription), ("reality", "Frankfurt-PQ", false));

    let dto = parsed.to_redacted_dto("0123456789abcdef0123456789abcdef".into());
    let json = serde_json::to_string(&dto).expect("serialize PendingImportDto");
    assert!(!json.contains(secret), "secret UUID must never appear in WebView DTO");
    assert!(json.contains(r#""pendingId":"0123456789abcdef0123456789abcdef""#));
    assert!(json.contains(r#""rawPreview":"vless://***@vpn.example.net:443?security=reality""#));
    assert!(json.contains(r#""isSubscription":false"#));

    let wrapped = "newhpw://import?uri=vless%3A%2F%2F11111111-2222-3333-4444-555555555555%40vpn.example.net%3A443%3Fsecurity%3Dtls%23Tokyo";
    let unwrapped = parse_pending_import(wrapped).expect("valid newhpw import");
    assert_eq!((unwrapped.scheme.as_str(), unwrapped.host.as_str(), unwrapped.name.as_str()), ("vless", "vpn.example.net", "Tokyo"));
}

#[test]
fn deep_link_parses_https_subscriptions_and_blocks_http_and_dup_uri() {
    for raw in [
        "happ://add/https://sub.example.net/v1/SECRET_TOKEN#HappSub",
        "happ://add/https%3A%2F%2Fsub.example.net%2Fv1%2FSECRET_TOKEN%23HappSub",
        "v2raytun://import/https://sub.example.net/v1/SECRET_TOKEN#HappSub",
        "hiddify://import/https%3A%2F%2Fsub.example.net%2Fv1%2FSECRET_TOKEN%23HappSub",
        "newhpw://add/https://sub.example.net/v1/SECRET_TOKEN#HappSub",
    ] {
        let p = parse_pending_import(raw).expect("valid https sub deep-link");
        assert!(p.is_subscription && p.scheme == "subscription" && p.port == 443 && p.security == "tls");
        assert_eq!(p.name, "HappSub");
        let dto = p.to_redacted_dto("deadbeef".into());
        assert!(!dto.raw_preview.contains("SECRET_TOKEN"));
        assert_eq!(dto.raw_preview, "https://sub.example.net:443/***");
    }
    let argv = vec!["happ://add/https://sub.example.net/x".to_owned()];
    assert_eq!(extract_uri_from_argv(&argv).as_deref(), Some(argv[0].as_str()));

    for bad in [
        "happ://add/http://sub.example.net/v1/abc",
        "newhpw://add/http://sub.example.net/v1/abc",
        "newhpw://import?uri=http%3A%2F%2Fsub.example.net%2Fv1%2Fabc",
        "newhpw://import?uri=vless%3A%2F%2Fu%40a%3A443&uri=vless%3A%2F%2Fu%40b%3A443",
        "newhpw://import?uri=vless%3A%2F%2Fu%40a%3A443&url=vless%3A%2F%2Fu%40b%3A443",
        "happ://add/javascript:alert(1)",
        "happ://add/file:///etc/passwd",
        "happ://add/https%3A%2F%2Fsub.example.net%2F%0aevil",
        "happ://evil",
    ] {
        assert!(parse_pending_import(bad).is_err(), "must reject {bad}");
    }
}

#[test]
fn deep_link_size_limit_control_chars_and_session_id_guard() {
    let oversized = format!("vless://u@h:443#{}", "a".repeat(MAX_DEEP_LINK_BYTES));
    assert!(parse_pending_import(&oversized).is_err());
    assert!(parse_pending_import("vless://u@h:443#bad\nname").is_err());
    assert!(parse_pending_import("newhpw://evil").is_err());
    assert!(parse_pending_import("https://example.com/not-a-vpn").is_err());
    assert!(validate_session_id("-evil").is_err());
    assert!(validate_session_id("--data-dir").is_err());
    assert_eq!(validate_session_id("hpwd").as_deref(), Ok("hpwd"));
}

#[test]
fn subscription_dto_redacts_raw_url_and_serializes_camel_case() {
    let entry = SubscriptionEntry {
        tag: "provider-a".to_owned(),
        url: "https://sub.example.net/secret/SUPER_SECRET_TOKEN_987654".to_owned(),
        meta: SubscriptionMeta {
            upload: 1024, download: 2048, total: 10_000, expire: 1_900_000_000,
            profile_title: Some("PQ Cloud".to_owned()),
            fallback_url: Some("https://backup.example.net/sub".to_owned()),
            provider_id: Some("prov-42".to_owned()),
            hwid_required: true, hide_settings: true, update_always: true,
            ..SubscriptionMeta::default()
        },
    };
    let json = serde_json::to_string(&SubscriptionDto::from_entry(&entry)).expect("serialize");
    assert!(!json.contains("SUPER_SECRET_TOKEN_987654"));
    assert!(json.contains(r#""profileTitle":"PQ Cloud""#));
    assert!(json.contains(r#""providerId":"prov-42""#));
    assert!(json.contains(r#""hwidRequired":true"#));
    let from_ipc = SubscriptionDto::from_redacted(RedactedSubscription {
        tag: "provider-a".into(), provider_id: Some("prov-42".into()), update_always: true,
        ..RedactedSubscription::default()
    });
    assert_eq!(from_ipc.provider_id.as_deref(), Some("prov-42"));
}

#[test]
fn profile_dto_and_launch_config_and_pq_update() {
    let mut prof = ServerProfile::new(ProxyKind::XrayJson, "multi-outbound".into(), 443);
    prof.push_extra("balancers_count", "2");
    prof.push_extra("balancer_types", "leastPing,random");
    prof.push_extra("outbounds_count", "5");
    let json = serde_json::to_string(&ProfileSummary::from_server_profile(&prof)).expect("serialize");
    assert!(json.contains(r#""balancersCount":2"#) && json.contains(r#""outboundsCount":5"#));
    let dto_ipc = ProfileSummary::from_redacted(RedactedProfile {
        id: "id1".into(), name: "Balanced".into(), kind: "xray_json".into(),
        host: "multi-outbound".into(), port: 443, security: "reality".into(),
        balancers_count: 1, balancer_types: "leastLoad".into(), outbounds_count: 4,
        sub_tag: "provider-a".into(),
    });
    assert_eq!((dto_ipc.balancers_count, dto_ipc.outbounds_count), (1, 4));

    let (cfg, uri) = parse_launch_config(vec![
        "--session".into(), "custom-sess".into(), "--key-dir=/tmp/hpw-keys".into(),
        "--deep-link".into(), "newhpw://import?uri=vless%3A%2F%2Fu%40h%3A443".into(),
    ]);
    assert_eq!((cfg.session_id.as_str(), uri.is_some()), ("custom-sess", true));
    let info = VerifiedUpdateInfo {
        current_version: "0.1.0".into(), available_version: Some("0.2.0".into()),
        stage: UpdateStage::Available, pq_signature_verified: true, dual_hash_verified: false,
        artifact_url: Some("https://github.com/newhpw/new_hpw/releases/v0.2.0/hpw.exe".into()),
        artifact_size: 4_096, sha3_512_prefix: "deadbeef01234567".into(),
        blake3_prefix: "0123456789abcdef".into(), detail: "verified".into(),
    };
    let dto = PqUpdatePayload::from_verified(info);
    assert!(dto.update_available && dto.verified && dto.ed25519_ok && dto.pq_sig_ok);
    let c: ThemeAssetInput = serde_json::from_str(r#"{"path":"a","dataBase64":"AA"}"#).unwrap();
    let s: ThemeAssetInput = serde_json::from_str(r#"{"path":"a","data_base64":"AA"}"#).unwrap();
    assert_eq!(c, s);
    assert_eq!(format_theme_name("obsidian-pq"), "Obsidian PQ");
}
