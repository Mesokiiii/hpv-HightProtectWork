//! Programmatic multi-outbound Xray balancer config generator.

use crate::protocol::ServerProfile;
use crate::routing::RouteAction;
use crate::storage::config_gen::json_fmt::{push_kv_bool, push_kv_str, push_kv_str_array, push_kv_u64, sanitize_field};
use crate::storage::config_gen::xray_json::{append_inbounds, collect_rules_for_action, validate_loglevel, PRIVATE_LAN_RULE};
use crate::storage::config_gen::xray_outbound::append_tagged_proxy_outbound;
use crate::storage::config_gen::xray_raw_parts::is_http_url;
use crate::storage::store::route_codec::RouteRule;
use crate::storage::store::settings::AppSettings;
use crate::storage::StorageError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BalancerStrategy { Random, RoundRobin, LeastPing, LeastLoad(LeastLoadSettings) }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeastLoadCost { pub match_expr: String, pub regexp: bool, pub value: String }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeastLoadSettings {
    pub expected: u32, pub max_rtt: String, pub tolerance: String,
    pub baselines: Vec<String>, pub costs: Vec<LeastLoadCost>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BalancerRule {
    pub tag: String, pub selector: Vec<String>,
    pub strategy: BalancerStrategy, pub fallback_tag: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservatorySpec {
    pub subject_selector: Vec<String>, pub probe_url: String,
    pub interval: String, pub timeout: String, pub sampling: u32, pub burst: bool,
}

/// Synthesizes a multi-outbound balanced `xray-core` JSON config from standard URI profiles.
pub fn generate_balanced_xray_config(
    profiles: &[&ServerProfile], balancer: &BalancerRule, observatory: Option<&ObservatorySpec>,
    settings: &AppSettings, rules: &[RouteRule], loglevel: &str,
) -> Result<String, StorageError> {
    let level = validate_loglevel(loglevel)?;
    settings.validate()?;
    if profiles.is_empty() { return Err(StorageError::InvalidFormat("at least one profile required for balancer")); }
    let bal_tag = req_non_empty(&balancer.tag, "invalid balancer tag")?;
    req_list(&balancer.selector, "invalid balancer selector")?;

    let mut out = String::with_capacity(2048);
    out.push_str("{\"log\":{"); push_kv_str(&mut out, false, "loglevel", level); out.push('}');
    append_inbounds(&mut out, settings);
    out.push_str(",\"outbounds\":[");
    for (idx, profile) in profiles.iter().enumerate() {
        if idx > 0 { out.push(','); }
        append_tagged_proxy_outbound(&mut out, &format!("proxy-{idx}"), profile)?;
    }
    out.push_str(",{\"tag\":\"direct\",\"protocol\":\"freedom\"},{\"tag\":\"block\",\"protocol\":\"blackhole\"}]");
    if let Some(obs) = observatory { append_observatory(&mut out, obs)?; }
    out.push_str(",\"routing\":{\"domainStrategy\":\"IPIfNonMatch\",\"balancers\":[");
    append_balancer(&mut out, bal_tag, balancer)?;
    out.push_str("],\"rules\":["); out.push_str(PRIVATE_LAN_RULE);
    for action in [RouteAction::Block, RouteAction::Direct, RouteAction::Proxy] {
        let (domains, ips) = collect_rules_for_action(rules, action)?;
        let (rk, rv) = if action == RouteAction::Proxy { ("balancerTag", bal_tag) } else { ("outboundTag", action.as_str()) };
        for (field, vals) in [("domain", &domains), ("ip", &ips)] {
            if !vals.is_empty() {
                out.push_str(",{\"type\":\"field\""); push_kv_str_array(&mut out, true, field, vals);
                push_kv_str(&mut out, true, rk, rv); out.push('}');
            }
        }
    }
    out.push_str(",{\"type\":\"field\",\"network\":\"tcp,udp\"");
    push_kv_str(&mut out, true, "balancerTag", bal_tag); out.push_str("}]}}");
    Ok(out)
}

fn append_observatory(out: &mut String, obs: &ObservatorySpec) -> Result<(), StorageError> {
    req_list(&obs.subject_selector, "invalid observatory subjectSelector")?;
    if !is_http_url(&obs.probe_url) { return Err(StorageError::InvalidFormat("invalid observatory probe_url")); }
    let interval = sanitize_field(obs.interval.trim(), "invalid observatory interval")?;
    let timeout = sanitize_field(obs.timeout.trim(), "invalid observatory timeout")?;
    out.push_str(if obs.burst { ",\"burstObservatory\":{" } else { ",\"observatory\":{" });
    push_kv_str_array(out, false, "subjectSelector", &obs.subject_selector);
    if obs.burst {
        out.push_str(",\"pingConfig\":{");
        push_kv_str(out, false, "destination", &obs.probe_url);
        if !interval.is_empty() { push_kv_str(out, true, "interval", interval); }
        push_kv_u64(out, true, "sampling", u64::from(obs.sampling));
        if !timeout.is_empty() { push_kv_str(out, true, "timeout", timeout); }
        out.push_str("}}");
    } else {
        push_kv_str(out, true, "probeUrl", &obs.probe_url);
        if !interval.is_empty() { push_kv_str(out, true, "probeInterval", interval); }
        push_kv_bool(out, true, "enableConcurrency", true);
        out.push('}');
    }
    Ok(())
}

fn append_balancer(out: &mut String, tag: &str, bal: &BalancerRule) -> Result<(), StorageError> {
    out.push('{'); push_kv_str(out, false, "tag", tag);
    push_kv_str_array(out, true, "selector", &bal.selector);
    out.push_str(",\"strategy\":{");
    match &bal.strategy {
        BalancerStrategy::Random => push_kv_str(out, false, "type", "random"),
        BalancerStrategy::RoundRobin => push_kv_str(out, false, "type", "roundRobin"),
        BalancerStrategy::LeastPing => push_kv_str(out, false, "type", "leastPing"),
        BalancerStrategy::LeastLoad(s) => {
            push_kv_str(out, false, "type", "leastLoad"); out.push_str(",\"settings\":{");
            push_kv_u64(out, false, "expected", u64::from(s.expected));
            if !s.max_rtt.is_empty() { push_kv_str(out, true, "maxRTT", sanitize_field(&s.max_rtt, "invalid maxRTT")?); }
            if !s.tolerance.is_empty() { push_kv_num(out, true, "tolerance", &s.tolerance)?; }
            if !s.baselines.is_empty() { req_list(&s.baselines, "invalid baseline")?; push_kv_str_array(out, true, "baselines", &s.baselines); }
            if !s.costs.is_empty() {
                out.push_str(",\"costs\":[");
                for (i, c) in s.costs.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    out.push('{'); push_kv_str(out, false, "match", req_non_empty(&c.match_expr, "invalid cost match")?);
                    push_kv_bool(out, true, "regexp", c.regexp); push_kv_num(out, true, "value", &c.value)?; out.push('}');
                }
                out.push(']');
            }
            out.push('}');
        }
    }
    out.push('}');
    if let Some(fb) = &bal.fallback_tag { push_kv_str(out, true, "fallbackTag", req_non_empty(fb, "invalid fallbackTag")?); }
    out.push('}');
    Ok(())
}

fn req_non_empty<'a>(s: &'a str, label: &'static str) -> Result<&'a str, StorageError> {
    let t = sanitize_field(s.trim(), label)?;
    if t.is_empty() { Err(StorageError::InvalidFormat(label)) } else { Ok(t) }
}
fn req_list(items: &[String], label: &'static str) -> Result<(), StorageError> {
    if items.is_empty() { return Err(StorageError::InvalidFormat(label)); }
    for item in items { req_non_empty(item, label)?; }
    Ok(())
}
fn push_kv_num(out: &mut String, comma: bool, key: &str, raw: &str) -> Result<(), StorageError> {
    let s = raw.trim();
    let u = s.strip_prefix('-').unwrap_or(s);
    let ok = !u.is_empty() && s.len() <= 32 && !s.starts_with('+') && !u.starts_with('.') && !s.ends_with('.')
        && !s.contains(".e") && !s.contains(".E")
        && !(u.len() > 1 && u.starts_with('0') && u.as_bytes()[1].is_ascii_digit())
        && s.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E'))
        && s.parse::<f64>().is_ok_and(f64::is_finite);
    if !ok { return Err(StorageError::InvalidFormat("invalid numeric balancer setting")); }
    if comma { out.push(','); }
    out.push('"'); out.push_str(key); out.push_str("\":"); out.push_str(s);
    Ok(())
}
