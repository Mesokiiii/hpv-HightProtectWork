//! Programmatic multi-outbound Xray balancer config generator.

use crate::protocol::ServerProfile;
use crate::storage::config_gen::json_fmt::{push_json_str, push_kv_bool, push_kv_str, push_kv_str_array, push_kv_u64, sanitize_field};
use crate::storage::config_gen::xray_json::{append_inbounds, validate_loglevel, PRIVATE_LAN_RULE};
use crate::storage::config_gen::xray_options::append_ordered_user_rules_str;
use crate::storage::config_gen::xray_outbound::append_tagged_proxy_outbound;
use crate::storage::config_gen::xray_raw_checks::{is_forbidden_selector, is_reserved_tag};
use crate::storage::config_gen::xray_raw_guard::is_safe_public_probe_url;
use crate::storage::config_gen::xray_telegram::{append_telegram_guard_str, ProxyTarget};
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
    let level = validate_loglevel(loglevel)?; settings.validate()?;
    if profiles.is_empty() { return Err(StorageError::InvalidFormat("at least one profile required for balancer")); }
    let bal_tag = req_non_empty(&balancer.tag, "invalid balancer tag")?;
    if is_reserved_tag(bal_tag) { return Err(StorageError::InvalidFormat("reserved balancer tag")); }
    req_selectors(&balancer.selector, "invalid balancer selector")?;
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
    append_ordered_user_rules_str(&mut out, rules, "balancerTag", bal_tag)?;
    append_telegram_guard_str(&mut out, &ProxyTarget::Balancer(bal_tag.to_owned()));
    out.push_str(",{\"type\":\"field\",\"network\":\"tcp,udp\"");
    push_kv_str(&mut out, true, "balancerTag", bal_tag); out.push_str("}]}}"); Ok(out)
}
fn append_observatory(out: &mut String, obs: &ObservatorySpec) -> Result<(), StorageError> {
    req_selectors(&obs.subject_selector, "invalid observatory subjectSelector")?;
    if !is_safe_public_probe_url(&obs.probe_url) { return Err(StorageError::InvalidFormat("invalid observatory probe_url")); }
    let (interval, timeout) = (sanitize_field(obs.interval.trim(), "invalid observatory interval")?, sanitize_field(obs.timeout.trim(), "invalid observatory timeout")?);
    out.push_str(if obs.burst { ",\"burstObservatory\":{" } else { ",\"observatory\":{" });
    push_kv_str_array(out, false, "subjectSelector", &obs.subject_selector);
    if obs.burst {
        if !(1..=16).contains(&obs.sampling) { return Err(StorageError::InvalidFormat("observatory sampling out of bounds")); }
        out.push_str(",\"pingConfig\":{"); push_kv_str(out, false, "destination", &obs.probe_url);
        if !interval.is_empty() { push_kv_str(out, true, "interval", interval); }
        push_kv_u64(out, true, "sampling", u64::from(obs.sampling));
        if !timeout.is_empty() { push_kv_str(out, true, "timeout", timeout); }
        out.push_str("}}");
    } else {
        push_kv_str(out, true, "probeUrl", &obs.probe_url);
        if !interval.is_empty() { push_kv_str(out, true, "probeInterval", interval); }
        push_kv_bool(out, true, "enableConcurrency", true); out.push('}');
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
            if !(1..=64).contains(&s.expected) || s.baselines.len() > 16 || s.costs.len() > 64 {
                return Err(StorageError::InvalidFormat("balancer leastLoad setting out of bounds"));
            }
            push_kv_str(out, false, "type", "leastLoad"); out.push_str(",\"settings\":{");
            push_kv_u64(out, false, "expected", u64::from(s.expected));
            if !s.max_rtt.is_empty() { push_kv_str(out, true, "maxRTT", sanitize_field(&s.max_rtt, "invalid maxRTT")?); }
            if !s.tolerance.is_empty() { push_kv_num(out, true, "tolerance", &s.tolerance)?; }
            if !s.baselines.is_empty() { req_list(&s.baselines, "invalid baseline", 16)?; push_kv_str_array(out, true, "baselines", &s.baselines); }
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
    if let Some(fb) = &bal.fallback_tag {
        let fbt = req_non_empty(fb, "invalid fallbackTag")?;
        if is_reserved_tag(fbt) { return Err(StorageError::InvalidFormat("reserved balancer fallbackTag")); }
        push_kv_str(out, true, "fallbackTag", fbt);
    }
    out.push('}'); Ok(())
}
fn req_non_empty<'a>(s: &'a str, label: &'static str) -> Result<&'a str, StorageError> {
    let t = sanitize_field(s.trim(), label)?;
    if t.is_empty() { Err(StorageError::InvalidFormat(label)) } else { Ok(t) }
}
fn req_list(items: &[String], label: &'static str, max: usize) -> Result<(), StorageError> {
    if items.is_empty() || items.len() > max { return Err(StorageError::InvalidFormat(label)); }
    for item in items { req_non_empty(item, label)?; }
    Ok(())
}
fn req_selectors(items: &[String], label: &'static str) -> Result<(), StorageError> {
    req_list(items, label, 64)?;
    if items.iter().any(|s| is_forbidden_selector(s.trim())) { return Err(StorageError::InvalidFormat("reserved tag in selector")); }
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
    push_json_str(out, key); out.push(':'); out.push_str(s); Ok(())
}
