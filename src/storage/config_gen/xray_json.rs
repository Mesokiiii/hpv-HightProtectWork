//! Clean, sanitized `xray-core` JSON config generator from `ServerProfile` + `AppSettings`.

use crate::protocol::{ProxyKind, ServerProfile};
use crate::storage::config_gen::json_fmt::{push_kv_bool, push_kv_str, push_kv_u64};
pub use crate::storage::config_gen::xray_extra_opts::{generate_xray_config_with_options, XrayExtraOptions};
use crate::storage::config_gen::xray_options::{append_ordered_user_rules_str, XrayRuntimeHints};
use crate::storage::config_gen::xray_outbound::append_proxy_outbound;
use crate::storage::config_gen::xray_raw_sanitize::sanitize_xray_json_with_hints;
use crate::storage::config_gen::xray_telegram::{append_telegram_guard_str, ProxyTarget};
use crate::storage::config_gen::xray_tun_bind::apply_runtime_hints_to_json;
use crate::storage::store::route_codec::RouteRule;
use crate::storage::store::settings::AppSettings;
use crate::storage::StorageError;

/// Priority-0 safety CIDRs (unspecified, loopback, link-local, bench/NAT64/reserved, multicast, broadcast).
pub(crate) const SAFETY_DIRECT_RULE: &str = concat!(
    "{\"type\":\"field\",\"ip\":[",
    "\"0.0.0.0/8\",\"127.0.0.0/8\",\"169.254.0.0/16\",\"192.0.0.0/24\",\"198.18.0.0/15\",",
    "\"224.0.0.0/4\",\"240.0.0.0/4\",\"255.255.255.255/32\",\"::/128\",\"::1/128\",",
    "\"::ffff:0:0/96\",\"64:ff9b::/96\",\"fe80::/10\",\"ff00::/8\"",
    "],\"outboundTag\":\"direct\"}"
);

/// Standalone RFC1918 / CGNAT / loopback / link-local / ULA / reserved / multicast direct routing rule
/// (runs cleanly without requiring external `geoip.dat`).
pub(crate) const PRIVATE_LAN_RULE: &str = concat!(
    "{\"type\":\"field\",\"ip\":[",
    "\"0.0.0.0/8\",\"127.0.0.0/8\",\"10.0.0.0/8\",\"100.64.0.0/10\",\"172.16.0.0/12\",",
    "\"192.0.0.0/24\",\"192.168.0.0/16\",\"198.18.0.0/15\",\"169.254.0.0/16\",",
    "\"224.0.0.0/4\",\"240.0.0.0/4\",\"255.255.255.255/32\",\"::/128\",\"::1/128\",",
    "\"::ffff:0:0/96\",\"64:ff9b::/96\",\"fc00::/7\",\"fe80::/10\",\"ff00::/8\"",
    "],\"outboundTag\":\"direct\"}"
);

/// Generates a minimal, sanitized `xray-core` JSON configuration string
/// with the default `"warning"` loglevel.
pub fn generate_xray_config(
    profile: &ServerProfile,
    settings: &AppSettings,
    rules: &[RouteRule],
) -> Result<String, StorageError> {
    generate_xray_config_with_hints(profile, settings, rules, &XrayRuntimeHints::default())
}

/// Generates a minimal, sanitized `xray-core` JSON configuration string
/// using an explicitly allowlisted `loglevel` (`none`, `error`, `warning`, `info`, `debug`).
pub fn generate_xray_config_with_loglevel(
    profile: &ServerProfile,
    settings: &AppSettings,
    rules: &[RouteRule],
    loglevel: &str,
) -> Result<String, StorageError> {
    let hints = XrayRuntimeHints::with_loglevel(loglevel);
    generate_xray_config_with_hints(profile, settings, rules, &hints)
}

/// Generates a sanitized `xray-core` JSON configuration string applying trusted runtime hints
/// (TUN uplink interface binding, pinned server DNS hosts, Telegram Guard, DPI fragment, presets).
pub fn generate_xray_config_with_hints(
    profile: &ServerProfile,
    settings: &AppSettings,
    rules: &[RouteRule],
    hints: &XrayRuntimeHints,
) -> Result<String, StorageError> {
    let level = hints.validate()?;
    settings.validate()?;
    if profile.kind == ProxyKind::XrayJson {
        let base = sanitize_xray_json_with_hints(profile, settings, rules, hints)?;
        return apply_runtime_hints_to_json(&base, hints, settings.dpi_bypass);
    }

    let mut out = String::with_capacity(1536);
    out.push_str("{\"log\":{");
    push_kv_str(&mut out, false, "loglevel", level);
    out.push('}');

    append_inbounds(&mut out, settings);

    out.push_str(",\"outbounds\":[");
    append_proxy_outbound(&mut out, profile)?;
    out.push_str(",{\"tag\":\"direct\",\"protocol\":\"freedom\"}");
    out.push_str(",{\"tag\":\"block\",\"protocol\":\"blackhole\"}]");

    append_routing(&mut out, rules, hints)?;
    out.push('}');
    apply_runtime_hints_to_json(&out, hints, settings.dpi_bypass)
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
    out.push_str("},\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\",\"tls\",\"quic\"],\"routeOnly\":true}}");

    out.push_str(",{");
    push_kv_str(out, false, "tag", "http-in");
    push_kv_str(out, true, "listen", "127.0.0.1");
    push_kv_u64(out, true, "port", u64::from(settings.http_port));
    push_kv_str(out, true, "protocol", "http");
    out.push_str(",\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\",\"tls\",\"quic\"],\"routeOnly\":true}}]");
}

fn append_routing(
    out: &mut String,
    rules: &[RouteRule],
    hints: &XrayRuntimeHints,
) -> Result<(), StorageError> {
    out.push_str(",\"routing\":{\"domainStrategy\":\"IPIfNonMatch\",\"rules\":[");
    out.push_str(if hints.lan_direct { PRIVATE_LAN_RULE } else { SAFETY_DIRECT_RULE });
    append_ordered_user_rules_str(out, rules, "outboundTag", "proxy")?;
    append_telegram_guard_str(out, &ProxyTarget::Outbound("proxy".into()));

    match hints.routing_preset.as_str() {
        "ru-direct" => {
            out.push_str(",{\"type\":\"field\",\"domain\":[\"geosite:category-ru\"],\"outboundTag\":\"direct\"}");
            out.push_str(",{\"type\":\"field\",\"ip\":[\"geoip:ru\"],\"outboundTag\":\"direct\"}");
            out.push_str(",{\"type\":\"field\",\"network\":\"tcp,udp\",\"outboundTag\":\"proxy\"}");
        }
        "blocked" => {
            out.push_str(",{\"type\":\"field\",\"network\":\"tcp,udp\",\"outboundTag\":\"direct\"}");
        }
        _ => {
            out.push_str(",{\"type\":\"field\",\"network\":\"tcp,udp\",\"outboundTag\":\"proxy\"}");
        }
    }
    out.push_str("]}");
    Ok(())
}
