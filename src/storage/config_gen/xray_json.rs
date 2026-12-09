//! Clean, sanitized `xray-core` JSON config generator from `ServerProfile` + `AppSettings`.

use crate::protocol::{ProxyKind, ServerProfile};
use crate::routing::RouteAction;
use crate::storage::config_gen::json_fmt::{
    push_kv_bool, push_kv_str, push_kv_str_array, push_kv_u64, sanitize_field,
};
use crate::storage::config_gen::xray_outbound::append_proxy_outbound;
use crate::storage::config_gen::xray_raw_sanitize::sanitize_xray_json_profile;
use crate::storage::store::route_codec::{RouteMatchKind, RouteRule};
use crate::storage::store::settings::AppSettings;
use crate::storage::StorageError;

/// Standalone RFC1918 / loopback / link-local / ULA direct routing rule
/// (runs cleanly without requiring external `geoip.dat`).
pub(crate) const PRIVATE_LAN_RULE: &str = concat!(
    "{\"type\":\"field\",\"ip\":[",
    "\"127.0.0.0/8\",\"10.0.0.0/8\",\"172.16.0.0/12\",\"192.168.0.0/16\",",
    "\"169.254.0.0/16\",\"::1/128\",\"fc00::/7\",\"fe80::/10\"",
    "],\"outboundTag\":\"direct\"}"
);

/// Generates a minimal, sanitized `xray-core` JSON configuration string
/// with the default `"warning"` loglevel.
///
/// Guarantees:
/// - Loopback-only (`127.0.0.1`) SOCKS5 and HTTP inbounds.
/// - Zero dangerous fields (`api`, `stats`, `policy`, `allowInsecure: true`, log file paths).
/// - Strictly escaped JSON strings preventing injection from untrusted subscriptions.
pub fn generate_xray_config(
    profile: &ServerProfile,
    settings: &AppSettings,
    rules: &[RouteRule],
) -> Result<String, StorageError> {
    generate_xray_config_with_loglevel(profile, settings, rules, "warning")
}

/// Generates a minimal, sanitized `xray-core` JSON configuration string
/// using an explicitly allowlisted `loglevel` (`none`, `error`, `warning`, `info`, `debug`).
pub fn generate_xray_config_with_loglevel(
    profile: &ServerProfile,
    settings: &AppSettings,
    rules: &[RouteRule],
    loglevel: &str,
) -> Result<String, StorageError> {
    let level = validate_loglevel(loglevel)?;
    settings.validate()?;
    if profile.kind == ProxyKind::XrayJson || profile.get_extra("xray_json").is_some() {
        return sanitize_xray_json_profile(profile, settings, rules, level);
    }

    let mut out = String::with_capacity(1024);
    out.push_str("{\"log\":{");
    push_kv_str(&mut out, false, "loglevel", level);
    out.push('}');

    append_inbounds(&mut out, settings);

    out.push_str(",\"outbounds\":[");
    append_proxy_outbound(&mut out, profile)?;
    out.push_str(",{\"tag\":\"direct\",\"protocol\":\"freedom\"}");
    out.push_str(",{\"tag\":\"block\",\"protocol\":\"blackhole\"}]");

    append_routing(&mut out, rules)?;
    out.push('}');
    Ok(out)
}

pub(crate) fn validate_loglevel(raw: &str) -> Result<&'static str, StorageError> {
    match raw {
        "none" => Ok("none"),
        "error" => Ok("error"),
        "warning" => Ok("warning"),
        "info" => Ok("info"),
        "debug" => Ok("debug"),
        _ => Err(StorageError::InvalidFormat("invalid xray loglevel")),
    }
}

pub(crate) fn append_inbounds(out: &mut String, settings: &AppSettings) {
    out.push_str(",\"inbounds\":[{");
    push_kv_str(out, false, "tag", "socks-in");
    push_kv_str(out, true, "listen", "127.0.0.1");
    push_kv_u64(out, true, "port", u64::from(settings.socks_port));
    push_kv_str(out, true, "protocol", "socks");
    out.push_str(",\"settings\":{");
    push_kv_str(out, false, "auth", "noauth");
    push_kv_bool(out, true, "udp", true);
    push_kv_str(out, true, "ip", "127.0.0.1");
    out.push_str("},\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\",\"tls\",\"quic\"]}}");

    out.push_str(",{");
    push_kv_str(out, false, "tag", "http-in");
    push_kv_str(out, true, "listen", "127.0.0.1");
    push_kv_u64(out, true, "port", u64::from(settings.http_port));
    push_kv_str(out, true, "protocol", "http");
    out.push_str(",\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\",\"tls\",\"quic\"]}}]");
}

fn append_routing(out: &mut String, rules: &[RouteRule]) -> Result<(), StorageError> {
    out.push_str(",\"routing\":{\"domainStrategy\":\"IPIfNonMatch\",\"rules\":[");
    out.push_str(PRIVATE_LAN_RULE);

    for action in [RouteAction::Block, RouteAction::Direct, RouteAction::Proxy] {
        let (domains, ips) = collect_rules_for_action(rules, action)?;
        if !domains.is_empty() {
            out.push_str(",{\"type\":\"field\"");
            push_kv_str_array(out, true, "domain", &domains);
            push_kv_str(out, true, "outboundTag", action.as_str());
            out.push('}');
        }
        if !ips.is_empty() {
            out.push_str(",{\"type\":\"field\"");
            push_kv_str_array(out, true, "ip", &ips);
            push_kv_str(out, true, "outboundTag", action.as_str());
            out.push('}');
        }
    }
    out.push_str("]}");
    Ok(())
}

pub(crate) fn collect_rules_for_action(
    rules: &[RouteRule],
    action: RouteAction,
) -> Result<(Vec<String>, Vec<String>), StorageError> {
    let mut domains = Vec::new();
    let mut ips = Vec::new();
    for r in rules.iter().filter(|r| r.action == action) {
        let pat = sanitize_field(r.pattern.trim(), "invalid route rule pattern")?;
        if pat.is_empty() {
            continue;
        }
        match r.match_kind {
            RouteMatchKind::DomainExact => domains.push(format!("full:{pat}")),
            RouteMatchKind::DomainSuffix => domains.push(format!("domain:{pat}")),
            RouteMatchKind::DomainKeyword => domains.push(format!("keyword:{pat}")),
            RouteMatchKind::CidrV4 | RouteMatchKind::CidrV6 => ips.push(pat.to_owned()),
            RouteMatchKind::Process => {}
        }
    }
    Ok((domains, ips))
}
