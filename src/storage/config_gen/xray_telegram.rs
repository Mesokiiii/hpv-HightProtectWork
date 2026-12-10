//! Priority-0 Telegram MTProto Force-Proxy Guard & dynamic `ProxyTarget` resolution.
//!
//! Uses ONLY the 9 official Telegram IPv4 CIDRs and 5 official IPv6 CIDRs from
//! `core.telegram.org/resources/cidr.txt` (excluding `95.161.64.0/20` which overlaps
//! Russian hosting ranges in `geoip:ru`).

use crate::ipc::wire::json_mini::JsonVal as J;
use crate::storage::config_gen::json_fmt::{push_kv_str, push_kv_str_array};
use crate::storage::config_gen::xray_raw_guard::find_ci;

/// Exact 9 official Telegram IPv4 CIDRs + 5 official Telegram IPv6 CIDRs.
pub const TELEGRAM_CIDRS: &[&str] = &[
    "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22",
    "91.108.20.0/22", "91.108.56.0/22", "149.154.160.0/20", "91.105.192.0/23",
    "185.76.151.0/24",
    "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2001:67c:4e8::/48",
    "2001:b28:f23c::/48", "2a0a:f280::/32",
];

/// Official Telegram domain suffixes routed through the active proxy target.
pub const TELEGRAM_DOMAINS: &[&str] = &[
    "domain:t.me", "domain:telegram.org", "domain:telegram.me",
    "domain:tdesktop.com", "domain:telesco.pe",
];

/// Resolved routing target for proxy-bound rules (`outboundTag` or `balancerTag`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyTarget {
    Outbound(String),
    Balancer(String),
}

impl ProxyTarget {
    /// Returns the JSON routing key (`"outboundTag"` or `"balancerTag"`) and tag value.
    #[inline]
    pub fn rule_kv(&self) -> (&'static str, &str) {
        match self {
            Self::Outbound(tag) => ("outboundTag", tag.as_str()),
            Self::Balancer(tag) => ("balancerTag", tag.as_str()),
        }
    }
}

#[inline]
fn is_utility_outbound(proto: &str, tag: &str) -> bool {
    matches!(proto.to_ascii_lowercase().as_str(), "freedom" | "blackhole" | "loopback" | "dns")
        || tag.eq_ignore_ascii_case("direct")
        || tag.eq_ignore_ascii_case("block")
        || tag.eq_ignore_ascii_case("fragment")
}

fn is_catch_all_rule(obj: &[(String, J)]) -> bool {
    !["ip", "domain", "protocol", "port", "inboundTag", "source", "user", "attrs"]
        .iter()
        .any(|k| find_ci(obj, k).is_some())
}

/// Deterministically resolves the active `ProxyTarget` (`balancerTag` or `outboundTag`)
/// for raw `XrayJson` configs so Telegram Guard and user Proxy rules never reference a
/// nonexistent `"proxy"` tag. Synthesizes `"tag":"proxy"` on the first non-utility
/// outbound if it omitted `"tag"`.
pub(crate) fn resolve_proxy_target(
    outbounds: &mut [J], balancers: Option<&[J]>, raw_rules: Option<&[J]>,
) -> ProxyTarget {
    let valid_bal = |t: &str| {
        balancers.is_some_and(|bs| bs.iter().any(|b| b.get("tag").and_then(J::as_str) == Some(t)))
    };
    let valid_out = |t: &str| {
        outbounds.iter().any(|o| {
            let tag = o.get("tag").and_then(J::as_str).unwrap_or("");
            let proto = o.get("protocol").and_then(J::as_str).unwrap_or("");
            tag == t && !is_utility_outbound(proto, tag)
        })
    };

    if let Some(rules) = raw_rules {
        for r in rules.iter().rev() {
            let Some(obj) = r.as_object() else { continue };
            if !is_catch_all_rule(obj) { continue; }
            if let Some(bt) = find_ci(obj, "balancerTag").and_then(J::as_str).filter(|t| valid_bal(t)) {
                return ProxyTarget::Balancer(bt.to_owned());
            }
            if let Some(ot) = find_ci(obj, "outboundTag").and_then(J::as_str).filter(|t| valid_out(t)) {
                return ProxyTarget::Outbound(ot.to_owned());
            }
        }
    }

    if let Some(bt) = balancers.and_then(|bs| bs.first()).and_then(|b| b.get("tag")).and_then(J::as_str) {
        return ProxyTarget::Balancer(bt.to_owned());
    }

    for o in outbounds.iter_mut() {
        let Some(obj) = o.as_object() else { continue };
        let proto = obj.iter().find(|(k, _)| k == "protocol").and_then(|(_, v)| v.as_str()).unwrap_or("");
        let tag = obj.iter().find(|(k, _)| k == "tag").and_then(|(_, v)| v.as_str()).unwrap_or("");
        if is_utility_outbound(proto, tag) { continue; }
        if !tag.is_empty() { return ProxyTarget::Outbound(tag.to_owned()); }
        if let J::Object(ref mut entries) = o {
            entries.insert(0, ("tag".into(), J::Str("proxy".into())));
            return ProxyTarget::Outbound("proxy".into());
        }
    }
    ProxyTarget::Outbound("proxy".into())
}

/// Appends the two Telegram Guard rules (official CIDRs + official domains) onto a JSON rules string.
pub(crate) fn append_telegram_guard_str(out: &mut String, target: &ProxyTarget) {
    let (rk, rv) = target.rule_kv();
    let ips: Vec<String> = TELEGRAM_CIDRS.iter().map(|s| (*s).to_owned()).collect();
    let doms: Vec<String> = TELEGRAM_DOMAINS.iter().map(|s| (*s).to_owned()).collect();
    out.push_str(",{\"type\":\"field\"");
    push_kv_str_array(out, true, "ip", &ips);
    push_kv_str(out, true, rk, rv);
    out.push_str("},{\"type\":\"field\"");
    push_kv_str_array(out, true, "domain", &doms);
    push_kv_str(out, true, rk, rv);
    out.push('}');
}

/// Builds the two Telegram Guard `JsonVal` rules (official CIDRs + official domains).
pub(crate) fn build_telegram_guard_json(target: &ProxyTarget) -> [J; 2] {
    let (rk, rv) = target.rule_kv();
    let mk = |field: &str, vals: &[&str]| J::Object(vec![
        ("type".into(), J::Str("field".into())),
        (field.into(), J::Array(vals.iter().map(|s| J::Str((*s).into())).collect())),
        (rk.into(), J::Str(rv.into())),
    ]);
    [mk("ip", TELEGRAM_CIDRS), mk("domain", TELEGRAM_DOMAINS)]
}
