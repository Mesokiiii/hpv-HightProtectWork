//! Validation helpers and safety routing rules for raw `xray-core` JSON sanitization.

use crate::ipc::wire::json_mini::JsonVal as J;
use crate::storage::config_gen::xray_raw_parts::{clean_str, is_clean_text, push_opt, sanitize_tree};

/// Priority-0 immutable direct CIDRs preventing proxy/tunnel capture of loopback,
/// unspecified, link-local/IMDS, multicast, and broadcast traffic.
pub(crate) const P0_SAFETY_CIDRS: &[&str] = &[
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4",
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "fe80::/10", "ff00::/8",
    "224.0.0.0/4", "255.255.255.255/32",
];

/// Case-insensitive field lookup on a JSON object entry slice.
pub(crate) fn find_ci<'a>(obj: &'a [(String, J)], key: &str) -> Option<&'a J> {
    obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v)
}

/// Pushes a sanitized string field looked up case-insensitively under canonical `key`.
pub(crate) fn push_str_ci(out: &mut Vec<(String, J)>, obj: &[(String, J)], key: &str) {
    push_opt(out, key, find_ci(obj, key).and_then(clean_str).map(J::Str));
}

/// Pushes a boolean field looked up case-insensitively under canonical `key`.
pub(crate) fn push_bool_ci(out: &mut Vec<(String, J)>, obj: &[(String, J)], key: &str) {
    push_opt(out, key, find_ci(obj, key).and_then(J::as_bool).map(J::Bool));
}

/// Detects duplicate keys that collide under ASCII case-folding (Go `encoding/json`
/// case-variant key smuggling, e.g. `"tlsSettings"` alongside `"TlsSettings"`).
pub(crate) fn has_duplicate_ci_keys(obj: &[(String, J)]) -> bool {
    for (i, (ki, _)) in obj.iter().enumerate() {
        if obj[i + 1..].iter().any(|(kj, _)| ki.eq_ignore_ascii_case(kj)) {
            return true;
        }
    }
    false
}

/// Validates that an observatory probe/destination URL is a public `https://` endpoint.
pub(crate) fn is_safe_public_probe_url(s: &str) -> bool {
    crate::protocol::sub::ssrf_guard::validate_public_https_url(s).is_ok()
}

/// Builds the immutable Priority-0 `direct` safety-floor routing rule.
pub(crate) fn build_p0_safety_floor_rule() -> J {
    J::Object(vec![
        ("type".into(), J::Str("field".into())),
        ("ip".into(), J::Array(P0_SAFETY_CIDRS.iter().map(|c| J::Str((*c).into())).collect())),
        ("outboundTag".into(), J::Str("direct".into())),
    ])
}

/// Sanitizes a `freedom` outbound's `settings` object while stripping any `redirect`
/// key (case-insensitive) and rejecting duplicate case-variant keys.
pub(crate) fn strip_freedom_redirect(v: &J) -> Option<J> {
    let obj = v.as_object()?;
    if has_duplicate_ci_keys(obj) {
        return None;
    }
    let out: Vec<(String, J)> = obj
        .iter()
        .filter_map(|(k, val)| {
            (!k.eq_ignore_ascii_case("redirect") && is_clean_text(k, 256))
                .then(|| sanitize_tree(val).map(|sv| (k.clone(), sv)))
                .flatten()
        })
        .collect();
    (!out.is_empty()).then_some(J::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::wire::json_mini::parse_json;

    #[test]
    fn guards_detect_ci_dupes_strip_redirect_and_build_p0() {
        let dup = parse_json(r#"{"tlsSettings":{},"TlsSettings":{"allowInsecure":true}}"#).unwrap();
        assert!(has_duplicate_ci_keys(dup.as_object().unwrap()));
        let ok = parse_json(r#"{"tlsSettings":{},"network":"tcp"}"#).unwrap();
        assert!(!has_duplicate_ci_keys(ok.as_object().unwrap()));
        assert!(find_ci(ok.as_object().unwrap(), "TLSSETTINGS").is_some());

        let p0 = build_p0_safety_floor_rule();
        assert_eq!(p0.get("outboundTag").and_then(J::as_str), Some("direct"));
        assert_eq!(p0.get("ip").and_then(J::as_array).map(|a| a.len()), Some(14));

        let fr = parse_json(r#"{"Redirect":"127.0.0.1:22","fragment":{"packets":"tlshello"}}"#).unwrap();
        let cleaned = strip_freedom_redirect(&fr).expect("keep fragment");
        assert!(cleaned.get("fragment").is_some());
        assert!(find_ci(cleaned.as_object().unwrap(), "redirect").is_none());
        assert!(strip_freedom_redirect(&parse_json(r#"{"redirect":"127.0.0.1:80"}"#).unwrap()).is_none());

        assert!(is_safe_public_probe_url("https://www.gstatic.com/generate_204"));
        assert!(!is_safe_public_probe_url("http://www.gstatic.com/generate_204"));
        assert!(!is_safe_public_probe_url("https://169.254.169.254/latest/meta-data/"));
        assert!(!is_safe_public_probe_url("https://127.0.0.1:8080/probe"));
    }

    #[test]
    fn hints_bind_tun_telegram_guard_order_and_dpi_fragment() {
        use std::net::{IpAddr, Ipv4Addr};
        use crate::protocol::{ProxyKind, ServerProfile};
        use crate::routing::RouteAction;
        use crate::storage::config_gen::{generate_xray_config_with_hints, XrayRuntimeHints, TELEGRAM_CIDRS};
        use crate::storage::store::route_codec::{RouteMatchKind, RouteRule};
        use crate::storage::AppSettings;

        assert!(!TELEGRAM_CIDRS.contains(&"95.161.64.0/20"));
        assert_eq!(TELEGRAM_CIDRS.len(), 14);
        let mut p = ServerProfile::new(ProxyKind::Vless, "edge.example.net".into(), 443);
        (p.uuid_or_user, p.network, p.security, p.sni, p.pbk) = (
            "a1b2c3d4-e5f6-4789-9abc-def012345678".into(), "tcp".into(), "reality".into(),
            "www.microsoft.com".into(), "mQ8v-ExampleRealityPublicKey43CharsLong000".into(),
        );
        let hints = XrayRuntimeHints {
            uplink_interface: Some("Беспроводная сеть".into()),
            pinned_hosts: vec![("edge.example.net".into(), vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))])],
            routing_preset: "ru-direct".into(), lan_direct: true, provider_routing: true,
            dpi_fragment: Some(("tlshello".into(), "100-200".into(), "10-20".into())),
            ipv6: false, log_level: "info".into(),
        };
        let rules = vec![
            RouteRule { id: 1, match_kind: RouteMatchKind::DomainSuffix, pattern: "first.proxy".into(), action: RouteAction::Proxy },
            RouteRule { id: 2, match_kind: RouteMatchKind::DomainSuffix, pattern: "second.block".into(), action: RouteAction::Block },
        ];
        let json = generate_xray_config_with_hints(&p, &AppSettings::default(), &rules, &hints).expect("gen with hints");
        let parsed = parse_json(&json).expect("valid json");
        assert!(json.contains("\"routeOnly\":true") && json.contains("\"dialerProxy\":\"fragment\""));
        assert!(json.contains("\"interface\":\"Беспроводная сеть\"") && json.contains("\"198.51.100.9\""));
        assert!(json.contains("\"https://1.1.1.1/dns-query\"") && json.contains("\"0.0.0.0/8\"") && json.contains("\"ff00::/8\""));
        let r_arr = parsed.get("routing").and_then(|r| r.get("rules")).and_then(J::as_array).unwrap();
        let pos = |needle: &str| r_arr.iter().position(|x| format!("{x:?}").contains(needle)).unwrap();
        assert!(pos("first.proxy") < pos("second.block"), "user rule order must be preserved");
        assert!(pos("149.154.160.0/20") < pos("geosite:category-ru"), "Telegram Guard must precede geoip:ru");
        assert!(pos("domain:t.me") < pos("geoip:ru"), "Telegram domains must precede geoip:ru");
        assert!(json.contains("\"ip\":[\"::/0\"],\"outboundTag\":\"block\""), "ipv6=false must block ::/0");
    }
}
