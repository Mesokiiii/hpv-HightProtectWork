//! Trusted runtime options & preset routing helpers for Xray JSON generation.

use std::net::IpAddr;

use crate::routing::RouteAction;
use crate::storage::config_gen::json_fmt::{push_kv_str, push_kv_str_array, sanitize_field};
use crate::storage::config_gen::xray_json::validate_loglevel;
use crate::storage::store::route_codec::{RouteMatchKind, RouteRule};
use crate::storage::StorageError;

const DEFAULT_FRAG_PACKETS: &str = "tlshello";
const DEFAULT_FRAG_LENGTH: &str = "100-200";
const DEFAULT_FRAG_INTERVAL: &str = "10-20";

/// Trusted runtime hints injected by the daemon/UI into Xray JSON generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrayRuntimeHints {
    /// Physical uplink interface alias (UTF-8, e.g. `"Wi-Fi"` or Cyrillic) for TUN mode.
    pub uplink_interface: Option<String>,
    /// Pre-resolved server host -> public IP mappings pinned in trusted `dns.hosts`.
    pub pinned_hosts: Vec<(String, Vec<IpAddr>)>,
    /// Routing preset: `"all"` | `"ru-direct"` | `"blocked"`.
    pub routing_preset: String,
    /// Route RFC1918/CGNAT private LAN CIDRs directly (`true` by default).
    pub lan_direct: bool,
    /// Retain provider routing rules in raw `XrayJson` profiles (`true` by default).
    pub provider_routing: bool,
    /// Optional DPI TLS fragmentation `(packets, length, interval)`.
    pub dpi_fragment: Option<(String, String, String)>,
    /// Allow IPv6 DNS resolution (`false` -> `UseIPv4`, `true` -> `UseIP`).
    pub ipv6: bool,
    /// Xray loglevel (`none` | `error` | `warning` | `info` | `debug`).
    pub log_level: String,
}

impl Default for XrayRuntimeHints {
    fn default() -> Self {
        Self {
            uplink_interface: None, pinned_hosts: Vec::new(), routing_preset: "all".into(),
            lan_direct: true, provider_routing: true, dpi_fragment: None,
            ipv6: false, log_level: "warning".into(),
        }
    }
}

impl XrayRuntimeHints {
    /// Creates default hints with an explicit allowlisted `log_level`.
    pub fn with_loglevel(log_level: impl Into<String>) -> Self {
        Self { log_level: log_level.into(), ..Self::default() }
    }

    /// Validates all fields against control characters and allowlists.
    pub fn validate(&self) -> Result<&'static str, StorageError> {
        let lvl = validate_loglevel(self.log_level.as_str())?;
        if !matches!(self.routing_preset.as_str(), "all" | "ru-direct" | "blocked") {
            return Err(StorageError::InvalidFormat("invalid xray routing preset"));
        }
        if let Some(ref alias) = self.uplink_interface {
            if sanitize_field(alias.trim(), "invalid uplink interface")?.is_empty() {
                return Err(StorageError::InvalidFormat("uplink interface must be non-empty"));
            }
        }
        for (host, _) in &self.pinned_hosts {
            if sanitize_field(host.trim(), "invalid pinned dns host")?.is_empty() {
                return Err(StorageError::InvalidFormat("pinned dns host must be non-empty"));
            }
        }
        if let Some((ref p, ref l, ref i)) = self.dpi_fragment { validate_frag_tuple(p, l, i)?; }
        Ok(lvl)
    }

    /// Resolves effective DPI fragment parameters when enabled via hints or `dpi_bypass`.
    pub fn effective_dpi_fragment(&self, dpi_bypass: bool) -> Option<(&str, &str, &str)> {
        if let Some((ref p, ref l, ref i)) = self.dpi_fragment {
            return Some((p.trim(), l.trim(), i.trim()));
        }
        dpi_bypass.then_some((DEFAULT_FRAG_PACKETS, DEFAULT_FRAG_LENGTH, DEFAULT_FRAG_INTERVAL))
    }
}

fn validate_frag_tuple(packets: &str, length: &str, interval: &str) -> Result<(), StorageError> {
    let p = sanitize_field(packets.trim(), "invalid fragment packets")?;
    let l = sanitize_field(length.trim(), "invalid fragment length")?;
    let i = sanitize_field(interval.trim(), "invalid fragment interval")?;
    if p.is_empty() || !is_range_spec(l) || !is_range_spec(i) {
        return Err(StorageError::InvalidFormat("invalid dpi fragment parameters"));
    }
    Ok(())
}

fn is_range_spec(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 { return false; }
    match s.split_once('-') {
        Some((a, b)) => parse_u32(a).zip(parse_u32(b)).is_some_and(|(lo, hi)| lo <= hi),
        None => parse_u32(s).is_some(),
    }
}

fn parse_u32(s: &str) -> Option<u32> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten()
}

/// Appends custom `rules` in exact top-to-bottom UI priority order, batching only
/// consecutive rules sharing `(action, is_ip)` so precedence is strictly preserved.
pub(crate) fn append_ordered_user_rules_str(
    out: &mut String, rules: &[RouteRule], proxy_key: &str, proxy_val: &str,
) -> Result<(), StorageError> {
    let (mut batch, mut cur): (Vec<String>, Option<(RouteAction, bool)>) = (Vec::new(), None);
    for r in rules {
        let Some((is_ip, val)) = format_route_entry(r)? else { continue };
        let key = (r.action, is_ip);
        if cur.is_some() && cur != Some(key) {
            flush_rule_batch(out, cur.unwrap(), &batch, proxy_key, proxy_val);
            batch.clear();
        }
        cur = Some(key);
        batch.push(val);
    }
    if let Some(c) = cur {
        if !batch.is_empty() { flush_rule_batch(out, c, &batch, proxy_key, proxy_val); }
    }
    Ok(())
}

pub(crate) fn format_route_entry(r: &RouteRule) -> Result<Option<(bool, String)>, StorageError> {
    let pat = sanitize_field(r.pattern.trim(), "invalid route rule pattern")?;
    if pat.is_empty() { return Ok(None); }
    Ok(match r.match_kind {
        RouteMatchKind::DomainExact => Some((false, format!("full:{pat}"))),
        RouteMatchKind::DomainSuffix => Some((false, format!("domain:{pat}"))),
        RouteMatchKind::DomainKeyword => Some((false, format!("keyword:{pat}"))),
        RouteMatchKind::CidrV4 | RouteMatchKind::CidrV6 => Some((true, pat.to_owned())),
        RouteMatchKind::Process => None,
    })
}

fn flush_rule_batch(
    out: &mut String, (action, is_ip): (RouteAction, bool), vals: &[String], proxy_key: &str, proxy_val: &str,
) {
    let (rk, rv) = if action == RouteAction::Proxy { (proxy_key, proxy_val) } else { ("outboundTag", action.as_str()) };
    out.push_str(",{\"type\":\"field\"");
    push_kv_str_array(out, true, if is_ip { "ip" } else { "domain" }, vals);
    push_kv_str(out, true, rk, rv);
    out.push('}');
}
