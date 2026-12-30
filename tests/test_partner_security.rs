//! Integration tests for theme sandboxing, raw Xray JSON sanitization, SSRF guards, and secret redaction.

use new_hpw::app::daemon::secret_redact::{build_zero_secret_diagnostic, redact_sensitive_text};
use new_hpw::app::theme::{sanitize_theme_css, validate_asset_bytes, AssetKind};
use new_hpw::ipc::wire::json_mini::{parse_json, JsonVal};
use new_hpw::protocol::sub::ssrf_guard::validate_public_https_url;
use new_hpw::protocol::{encode_base64, ProxyKind, ServerProfile, SubscriptionMeta};
use new_hpw::storage::config_gen::sanitize_xray_json_profile;
use new_hpw::storage::AppSettings;

#[test]
fn css_and_svg_sandbox_blocks_layer_important_zindex_and_svg_use() {
    let safe_css = b":root { --accent: #0af; } .card { z-index: 42; opacity: 0.9; }";
    assert!(sanitize_theme_css("partner-ok", safe_css).is_ok());

    let blocked_css: &[(&str, &[u8])] = &[
        ("@layer", b"@layer base { body { color: red; } }"),
        ("@scope", b"@scope (.card) { a { color: red; } }"),
        ("!important", b"body { display: none !important; }"),
        ("! important", b"body { display: none ! important; }"),
        ("z-index max", b".overlay { z-index: 2147483647; }"),
        ("#hwidModal", b"#hwidModal { display: none; }"),
        ("[id*=killswitch]", b"[id*=killswitch] { opacity: 0; }"),
    ];
    for (label, css) in blocked_css {
        assert!(sanitize_theme_css("partner-bad", css).is_err(), "CSS must block {label}");
    }

    let safe_svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 8 8\"><circle r=\"3\"/></svg>";
    assert!(validate_asset_bytes(AssetKind::Svg, safe_svg).is_ok());

    let blocked_svg: &[(&str, &[u8])] = &[
        ("<use>", b"<svg xmlns=\"http://www.w3.org/2000/svg\"><use href=\"#x\"/></svg>"),
        ("<animate>", b"<svg xmlns=\"http://www.w3.org/2000/svg\"><animate attributeName=\"x\"/></svg>"),
        ("<a>", b"<svg xmlns=\"http://www.w3.org/2000/svg\"><a href=\"#x\"><rect/></a></svg>"),
    ];
    for (label, svg) in blocked_svg {
        assert!(validate_asset_bytes(AssetKind::Svg, svg).is_err(), "SVG must block {label}");
    }
}

#[test]
fn xray_sanitizer_enforces_p0_floor_case_insensitive_download_and_strips_hosts_redirect() {
    let raw = concat!(
        r#"{"dns":{"hosts":{"bank.example":"127.0.0.1"},"servers":["1.1.1.1"]},"#,
        r#""outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"vpn.example.com","port":443}]},"#,
        r#""streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"vpn.example.com","allowInsecure":true},"#,
        r#""xhttpSettings":{"path":"/xh","Extra":{"DownloadSettings":{"security":"tls","#,
        r#""TlsSettings":{"serverName":"dl.example.com","AllowInsecure":true,"masterKeyLog":"/tmp/k"}}}}}},"#,
        r#"{"tag":"direct","protocol":"freedom","settings":{"Redirect":"127.0.0.1:22","domainStrategy":"UseIP"}},"#,
        r#"{"tag":"frag-out","protocol":"freedom","settings":{"Redirect":"127.0.0.1:22","domainStrategy":"UseIP"}}],"#,
        r#""routing":{"rules":[{"type":"field","ip":["127.0.0.1/32"],"outboundTag":"proxy"}]},"#,
        r#""observatory":{"subjectSelector":["proxy"],"probeUrl":"http://127.0.0.1:8080"}}"#
    );
    let mut profile = ServerProfile::new(ProxyKind::XrayJson, "vpn.example.com".into(), 443);
    profile.push_extra("xray_json", raw);
    let sanitized = sanitize_xray_json_profile(&profile, &AppSettings::default(), &[], "warning")
        .expect("sanitize valid raw xray profile");
    let root = parse_json(&sanitized).expect("parse sanitized xray json");

    let rules = root.get("routing").and_then(|r| r.get("rules")).and_then(JsonVal::as_array).unwrap();
    assert!(rules.len() >= 2, "P0 floor must precede provider rule");
    assert_eq!(rules[0].get("outboundTag").and_then(JsonVal::as_str), Some("direct"));
    let p0_ips: Vec<&str> = rules[0].get("ip").and_then(JsonVal::as_array).unwrap()
        .iter().filter_map(JsonVal::as_str).collect();
    assert!(p0_ips.contains(&"127.0.0.0/8") && p0_ips.contains(&"169.254.0.0/16"));

    let outbounds = root.get("outbounds").and_then(JsonVal::as_array).unwrap();
    let dl_allow = outbounds[0].get("streamSettings").and_then(|s| s.get("xhttpSettings"))
        .and_then(|x| x.get("extra")).and_then(|e| e.get("downloadSettings"))
        .and_then(|d| d.get("tlsSettings")).and_then(|t| t.get("allowInsecure"))
        .and_then(JsonVal::as_bool);
    assert_eq!(dl_allow, Some(false), "DownloadSettings AllowInsecure must be forced false");
    assert!(!sanitized.to_ascii_lowercase().contains("\"allowinsecure\":true"));
    assert!(!sanitized.contains("masterKeyLog"), "masterKeyLog must be blocked");
    assert_eq!(outbounds[0].get("tag").and_then(JsonVal::as_str), Some("proxy"));
    let frag_set = outbounds[1].get("settings").and_then(JsonVal::as_object).unwrap();
    assert!(!frag_set.iter().any(|(k, _)| k.eq_ignore_ascii_case("redirect")));
    assert!(frag_set.iter().any(|(k, _)| k == "domainStrategy"));
    let sys_direct = outbounds.iter().find(|o| o.get("tag").and_then(JsonVal::as_str) == Some("direct")).unwrap();
    assert!(sys_direct.get("settings").is_none(), "provider direct hijack must be replaced by clean system direct");

    let dns_obj = root.get("dns").and_then(JsonVal::as_object).unwrap();
    assert!(!dns_obj.iter().any(|(k, _)| k.eq_ignore_ascii_case("hosts")));
    assert!(root.get("observatory").is_none(), "loopback probeUrl observatory must be stripped");

    let dup_raw = r#"{"outbounds":[{"tag":"p","protocol":"freedom","streamSettings":{"tlsSettings":{},"TlsSettings":{"allowInsecure":true}}}]}"#;
    let mut dup_prof = ServerProfile::new(ProxyKind::XrayJson, "vpn.example.com".into(), 443);
    dup_prof.push_extra("xray_json", dup_raw);
    assert!(sanitize_xray_json_profile(&dup_prof, &AppSettings::default(), &[], "warning").is_err());
}

#[test]
fn ssrf_guard_and_tg_renew_url_headers() {
    for bad in [
        "https://127.0.0.1/sub", "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/sub", "https://localhost/sub", "https://[::1]/sub",
    ] {
        assert!(validate_public_https_url(bad).is_err(), "SSRF guard must block {bad}");
    }
    assert_eq!(validate_public_https_url("https://sub.example.com/tok").unwrap(), "https://sub.example.com/tok");

    let (pk, sig) = ([0x42u8; 32], [0x99u8; 64]);
    let (pk_hdr, sig_hdr) = (format!("ed25519:{}", encode_base64(&pk)), format!("ed25519:{}", encode_base64(&sig)));
    let (theme_h, route_h) = (format!("blake3:{}", "a".repeat(64)), format!("blake3:{}", "b".repeat(64)));

    let meta = SubscriptionMeta::parse_from_headers([
        ("Renew-Url", "tg://resolve?domain=myvpnbot"),
        ("X-HPW-Provider-Pubkey", pk_hdr.as_str()),
        ("X-HPW-Policy", "0xFFFF000000010101"),
        ("X-HPW-Mirrors", "https://m1.example.com/s, https://127.0.0.1/evil, https://m2.example.com/s"),
        ("X-HPW-Theme-Hash", theme_h.as_str()),
        ("X-HPW-Routing-Hash", route_h.as_str()),
        ("X-HPW-Manifest-Url", "https://cdn.example.com/manifest.json"),
        ("X-HPW-Hwid-Reset-Url", "tg://resolve?domain=myvpnbot&start=reset"),
        ("X-HPW-Sub-Id", "partner-sub-42"),
        ("X-HPW-Body-Sig", sig_hdr.as_str()),
        ("X-HWID-Active", "2"),
        ("X-HWID-Limit", "5"),
    ]);
    assert_eq!(meta.renew_url.as_deref(), Some("tg://resolve?domain=myvpnbot"));
    assert_eq!((meta.provider_pubkey, meta.policy_flags), (Some(pk), 0x0001_0101));
    assert_eq!(meta.mirrors, vec!["https://m1.example.com/s", "https://m2.example.com/s"]);
    assert_eq!((meta.theme_blake3, meta.routing_blake3), (Some([0xAAu8; 32]), Some([0xBBu8; 32])));
    assert_eq!(meta.manifest_url.as_deref(), Some("https://cdn.example.com/manifest.json"));
    assert_eq!(meta.hwid_reset_url.as_deref(), Some("tg://resolve?domain=myvpnbot&start=reset"));
    assert_eq!((meta.stable_sub_id.as_deref(), meta.body_sig), (Some("partner-sub-42"), Some(sig)));
    assert_eq!((meta.hwid_active, meta.hwid_limit, meta.hwid_required), (Some(2), Some(5), true));
}

#[test]
fn secret_redactor_and_diagnostic_report_zero_secrets() {
    let (uuid, ip, tok) = ("550e8400-e29b-41d4-a716-446655440000", "198.51.100.42", "super_secret_sub_token_9876");
    let clean = redact_sensitive_text(&format!("dial {ip}:443 uuid={uuid} auth={tok}"), &[tok]);
    assert_eq!(clean, "dial [REDACTED]:443 uuid=[REDACTED] auth=[REDACTED]");

    let vless = format!("vless://{uuid}@{ip}:443?security=reality&pbk=REALITY_PBK_SECRET#Edge1");
    let diag = build_zero_secret_diagnostic(
        "1.0.0", true, true, true, 4, 1,
        &format!("connect failed on {vless} from 203.0.113.9 id={uuid}"),
    );
    assert!(diag.contains("=== new_hpw Diagnostic Report ==="));
    for leaked in [uuid, ip, "203.0.113.9", "vless://", "REALITY_PBK_SECRET", "Edge1"] {
        assert!(!diag.contains(leaked), "diagnostic report leaked: {leaked}");
    }
}
