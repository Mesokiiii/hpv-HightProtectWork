//! Unit tests for deep-link parsing, CLI launch config, and redacted DTO serialization.

use new_hpw::ipc::commands::{RedactedProfile, RedactedSubscription};
use new_hpw::protocol::{ProxyKind, ServerProfile, SubscriptionMeta};
use new_hpw::storage::SubscriptionEntry;
use new_hpw::updater::pipeline::{UpdateStage, VerifiedUpdateInfo};

use crate::commands::dto::{PqUpdatePayload, ProfileSummary, SubscriptionDto, ThemeAssetInput};
use crate::deep_link::{extract_uri_from_argv, parse_pending_import, MAX_DEEP_LINK_BYTES};
use crate::ipc_client::parse_launch_config;
use crate::state::format_theme_name;

#[test]
fn deep_link_parses_vless_and_wrapped_newhpw_scheme() {
    let raw = "vless://11111111-2222-3333-4444-555555555555@vpn.example.net:443?security=reality&sni=example.com#Frankfurt-PQ";
    let parsed = parse_pending_import(raw).expect("valid vless");
    assert_eq!(parsed.scheme, "vless");
    assert_eq!(parsed.host, "vpn.example.net");
    assert_eq!(parsed.port, 443);
    assert_eq!(parsed.security, "reality");
    assert_eq!(parsed.name, "Frankfurt-PQ");

    let wrapped = "newhpw://import?uri=vless%3A%2F%2F11111111-2222-3333-4444-555555555555%40vpn.example.net%3A443%3Fsecurity%3Dtls%23Tokyo";
    let unwrapped = parse_pending_import(wrapped).expect("valid newhpw import");
    assert_eq!(unwrapped.scheme, "vless");
    assert_eq!(unwrapped.host, "vpn.example.net");
    assert_eq!(unwrapped.name, "Tokyo");
}

#[test]
fn deep_link_parses_happ_and_subscription_wrappers() {
    let cases = [
        "happ://add/https://sub.example.net/v1/abc#HappSub",
        "happ://add/https%3A%2F%2Fsub.example.net%2Fv1%2Fabc%23HappSub",
        "v2raytun://import/https://sub.example.net/v1/abc#HappSub",
        "hiddify://import/https%3A%2F%2Fsub.example.net%2Fv1%2Fabc%23HappSub",
        "newhpw://add/https://sub.example.net/v1/abc#HappSub",
    ];
    for raw in cases {
        let p = parse_pending_import(raw).expect("valid sub deep-link");
        assert_eq!(p.scheme, "subscription");
        assert_eq!(p.host, "sub.example.net");
        assert_eq!(p.port, 443);
        assert_eq!(p.security, "tls");
        assert_eq!(p.name, "HappSub");
        assert_eq!(p.raw_uri, "https://sub.example.net/v1/abc#HappSub");
    }
    let argv = vec!["happ://add/https://sub.example.net/x".to_owned()];
    assert_eq!(extract_uri_from_argv(&argv).as_deref(), Some(argv[0].as_str()));

    for bad in [
        "happ://add/javascript:alert(1)",
        "happ://add/file:///etc/passwd",
        "happ://add/https%3A%2F%2Fsub.example.net%2F%0aevil",
        "happ://evil",
    ] {
        assert!(parse_pending_import(bad).is_err(), "must reject {bad}");
    }
}

#[test]
fn deep_link_enforces_size_limit_and_control_char_ban() {
    let oversized = format!("vless://u@h:443#{}", "a".repeat(MAX_DEEP_LINK_BYTES));
    assert!(parse_pending_import(&oversized).is_err());
    assert!(parse_pending_import("vless://u@h:443#bad\nname").is_err());
    assert!(parse_pending_import("newhpw://evil").is_err());
    assert!(parse_pending_import("https://example.com/not-a-vpn").is_err());
}

#[test]
fn subscription_dto_redacts_raw_url_and_serializes_camel_case() {
    let secret_url = "https://sub.example.net/secret/SUPER_SECRET_TOKEN_987654";
    let entry = SubscriptionEntry {
        tag: "provider-a".to_owned(),
        url: secret_url.to_owned(),
        meta: SubscriptionMeta {
            upload: 1024, download: 2048, total: 10_000, expire: 1_900_000_000,
            profile_title: Some("PQ Cloud".to_owned()),
            fallback_url: Some("https://backup.example.net/sub".to_owned()),
            provider_id: Some("prov-42".to_owned()),
            hwid_required: true, hide_settings: true, update_always: true,
            ..SubscriptionMeta::default()
        },
    };
    let dto = SubscriptionDto::from_entry(&entry);
    let json = serde_json::to_string(&dto).expect("serialize SubscriptionDto");
    assert!(!json.contains("SUPER_SECRET_TOKEN_987654"));
    assert!(json.contains(r#""profileTitle":"PQ Cloud""#));
    assert!(json.contains(r#""fallbackUrl":"https://backup.example.net/sub""#));
    assert!(json.contains(r#""providerId":"prov-42""#));
    assert!(json.contains(r#""hwidRequired":true"#));
    assert!(json.contains(r#""updateAlways":true"#));
    let from_ipc = SubscriptionDto::from_redacted(RedactedSubscription {
        tag: "provider-a".into(), provider_id: Some("prov-42".into()), update_always: true,
        ..RedactedSubscription::default()
    });
    assert_eq!(from_ipc.provider_id.as_deref(), Some("prov-42"));
    assert!(from_ipc.update_always);
}

#[test]
fn profile_dto_populates_balancers_and_outbounds_from_store_and_ipc() {
    let mut prof = ServerProfile::new(ProxyKind::XrayJson, "multi-outbound".into(), 443);
    prof.push_extra("balancers_count", "2");
    prof.push_extra("balancer_types", "leastPing,random");
    prof.push_extra("outbounds_count", "5");
    let dto_local = ProfileSummary::from_server_profile(&prof);
    let json = serde_json::to_string(&dto_local).expect("serialize ProfileSummary");
    assert!(json.contains(r#""balancersCount":2"#));
    assert!(json.contains(r#""balancerTypes":"leastPing,random""#));
    assert!(json.contains(r#""outboundsCount":5"#));

    let redacted = RedactedProfile {
        id: "id1".into(), name: "Balanced".into(), kind: "xray_json".into(),
        host: "multi-outbound".into(), port: 443, security: "reality".into(),
        balancers_count: 1, balancer_types: "leastLoad".into(), outbounds_count: 4,
        sub_tag: "provider-a".into(),
    };
    let dto_ipc = ProfileSummary::from_redacted(redacted);
    assert_eq!((dto_ipc.balancers_count, dto_ipc.outbounds_count), (1, 4));
    assert_eq!(dto_ipc.balancer_types, "leastLoad");
}

#[test]
fn launch_config_and_pq_update_and_theme_helpers() {
    let args = vec![
        "--session".into(), "custom-sess".into(), "--key-dir=/tmp/hpw-keys".into(),
        "--deep-link".into(), "newhpw://import?uri=vless%3A%2F%2Fu%40h%3A443".into(),
    ];
    let (cfg, uri) = parse_launch_config(args);
    assert_eq!(cfg.session_id, "custom-sess");
    assert_eq!(cfg.key_dir.to_string_lossy(), "/tmp/hpw-keys");
    assert_eq!(uri.as_deref(), Some("newhpw://import?uri=vless%3A%2F%2Fu%40h%3A443"));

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
