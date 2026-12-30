//! Extended trusted runtime options (`custom_dns`, `dns_mode`, `allow_lan`, `mux`) for Xray config gen.

use crate::ipc::wire::json_mini::{parse_json, try_to_json_string, JsonVal as J};
use crate::protocol::ServerProfile;
use crate::storage::config_gen::xray_json::generate_xray_config_with_hints;
use crate::storage::config_gen::xray_options::XrayRuntimeHints;
use crate::storage::config_gen::xray_raw_checks::is_safe_dns_addr;
use crate::storage::store::route_codec::RouteRule;
use crate::storage::store::settings::AppSettings;
use crate::storage::StorageError;

const DEFAULT_MUX_CONCURRENCY: u16 = 8;
const MAX_MUX_CONCURRENCY: u16 = 128;

/// Optional extended daemon settings applied on top of [`XrayRuntimeHints`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XrayExtraOptions<'a> {
    pub custom_dns: &'a [String],
    pub dns_mode: &'a str,
    pub allow_lan: bool,
    pub mux_enabled: bool,
    pub mux_concurrency: u16,
}

impl Default for XrayExtraOptions<'_> {
    fn default() -> Self {
        Self { custom_dns: &[], dns_mode: "", allow_lan: false, mux_enabled: false, mux_concurrency: 0 }
    }
}

/// Generates a sanitized Xray JSON config applying optional DNS, LAN bind, and mux settings.
pub fn generate_xray_config_with_options(
    profile: &ServerProfile,
    settings: &AppSettings,
    rules: &[RouteRule],
    hints: &XrayRuntimeHints,
    opts: &XrayExtraOptions<'_>,
) -> Result<String, StorageError> {
    validate_extra_options(opts)?;
    let base = generate_xray_config_with_hints(profile, settings, rules, hints)?;
    if opts.custom_dns.is_empty() && opts.dns_mode.is_empty() && !opts.allow_lan && !opts.mux_enabled {
        return Ok(base);
    }
    let mut root = parse_json(&base)
        .map_err(|_| StorageError::InvalidFormat("failed to parse generated xray json"))?;
    let J::Object(ref mut obj) = root else {
        return Err(StorageError::InvalidFormat("xray json root must be object"));
    };
    if opts.allow_lan {
        apply_allow_lan(obj);
    }
    if !opts.custom_dns.is_empty() || !opts.dns_mode.is_empty() {
        apply_dns_options(obj, opts.custom_dns, opts.dns_mode, hints.ipv6);
    }
    if opts.mux_enabled {
        let conc = if opts.mux_concurrency == 0 { DEFAULT_MUX_CONCURRENCY } else { opts.mux_concurrency };
        apply_mux_options(obj, conc);
    }
    try_to_json_string(&root).map_err(|_| StorageError::InvalidFormat("failed to serialize xray json"))
}

fn validate_extra_options(opts: &XrayExtraOptions<'_>) -> Result<(), StorageError> {
    for addr in opts.custom_dns {
        if !is_safe_dns_addr(addr) {
            return Err(StorageError::InvalidFormat("unsafe custom dns server address"));
        }
    }
    let mode = opts.dns_mode.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "" | "auto" | "doh" | "system" | "direct" | "ipv4" | "ipv6" | "both" | "useip" | "useipv4" | "useipv6") {
        return Err(StorageError::InvalidFormat("invalid dns_mode"));
    }
    if opts.mux_concurrency > MAX_MUX_CONCURRENCY {
        return Err(StorageError::InvalidFormat("mux_concurrency exceeds 128"));
    }
    Ok(())
}

fn apply_allow_lan(obj: &mut Vec<(String, J)>) {
    let Some((_, J::Array(inbounds))) = obj.iter_mut().find(|(k, _)| k == "inbounds") else { return; };
    for inb in inbounds {
        let J::Object(ref mut io) = inb else { continue; };
        upsert(io, "listen", J::Str("0.0.0.0".into()));
        if let Some((_, J::Object(ref mut set))) = io.iter_mut().find(|(k, _)| k == "settings") {
            if set.iter().any(|(k, _)| k == "ip") {
                upsert(set, "ip", J::Str("0.0.0.0".into()));
            }
        }
    }
}

fn apply_dns_options(obj: &mut Vec<(String, J)>, custom_dns: &[String], dns_mode: &str, ipv6: bool) {
    let dns = ensure_obj(obj, "dns");
    if !custom_dns.is_empty() {
        let servers = custom_dns.iter().map(|s| J::Str(s.trim().to_owned())).collect();
        upsert(dns, "servers", J::Array(servers));
    }
    let mode = dns_mode.trim().to_ascii_lowercase();
    let qs = match mode.as_str() {
        "ipv4" | "useipv4" => Some("UseIPv4"),
        "ipv6" | "useipv6" => Some("UseIPv6"),
        "both" | "useip" => Some("UseIP"),
        "doh" | "auto" | "system" | "direct" => Some(if ipv6 { "UseIP" } else { "UseIPv4" }),
        _ => None,
    };
    if let Some(val) = qs { upsert(dns, "queryStrategy", J::Str(val.into())); }
}

fn apply_mux_options(obj: &mut Vec<(String, J)>, concurrency: u16) {
    let Some((_, J::Array(outs))) = obj.iter_mut().find(|(k, _)| k == "outbounds") else { return; };
    for o in outs {
        let J::Object(ref mut oo) = o else { continue; };
        let proto = oo.iter().find(|(k, _)| k == "protocol").and_then(|(_, v)| v.as_str()).unwrap_or("");
        if !matches!(proto, "vless" | "vmess" | "trojan" | "shadowsocks") { continue; }
        let is_vision = proto == "vless" && oo.iter().find(|(k, _)| k == "settings").and_then(|(_, v)| v.get("vnext"))
            .and_then(J::as_array).and_then(|a| a.first()).and_then(|v| v.get("users"))
            .and_then(J::as_array).and_then(|a| a.first()).and_then(|u| u.get("flow")).and_then(J::as_str)
            .is_some_and(|f| f.starts_with("xtls-rprx-vision"));
        if is_vision { continue; }
        upsert(oo, "mux", J::Object(vec![("enabled".into(), J::Bool(true)), ("concurrency".into(), J::Int(i64::from(concurrency)))]));
    }
}

fn upsert(obj: &mut Vec<(String, J)>, key: &str, val: J) {
    if let Some((_, slot)) = obj.iter_mut().find(|(k, _)| k == key) { *slot = val; } else { obj.push((key.into(), val)); }
}

fn ensure_obj<'a>(obj: &'a mut Vec<(String, J)>, key: &str) -> &'a mut Vec<(String, J)> {
    if let Some(pos) = obj.iter().position(|(k, _)| k == key) {
        if !matches!(obj[pos].1, J::Object(_)) { obj[pos].1 = J::Object(Vec::new()); }
        let J::Object(ref mut m) = obj[pos].1 else { unreachable!() };
        return m;
    }
    obj.push((key.into(), J::Object(Vec::new())));
    let J::Object(ref mut m) = obj.last_mut().unwrap().1 else { unreachable!() };
    m
}
