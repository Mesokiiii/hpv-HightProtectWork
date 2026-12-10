//! Routing, balancer, and JSON tree sanitizers for raw Xray JSON profiles.

use crate::ipc::wire::json_mini::JsonVal as J;
use crate::routing::RouteAction;
use crate::storage::config_gen::xray_options::{format_route_entry, XrayRuntimeHints};
use crate::storage::config_gen::xray_raw_guard::{build_p0_safety_floor_rule, find_ci, has_duplicate_ci_keys, push_str_ci};
use crate::storage::config_gen::xray_telegram::{build_telegram_guard_json, resolve_proxy_target, ProxyTarget};
use crate::storage::store::route_codec::RouteRule;
use crate::storage::StorageError;

pub(crate) const PRIVATE_CIDRS: &[&str] = &[
    "0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
];

pub(crate) fn is_clean_text(s: &str, max: usize) -> bool { s.len() <= max && !s.bytes().any(|b| b < 0x20 || b == 0x7F) }
pub(crate) fn clean_str(v: &J) -> Option<String> { v.as_str().filter(|s| !s.is_empty() && is_clean_text(s, 4096)).map(str::to_owned) }
pub(crate) fn clean_str_arr(v: &J) -> Option<Vec<J>> {
    let out: Vec<J> = v.as_array()?.iter().filter_map(clean_str).map(J::Str).collect();
    (!out.is_empty()).then_some(out)
}
pub(crate) fn is_http_url(s: &str) -> bool { (s.starts_with("https://") || s.starts_with("http://")) && s.len() > 7 && is_clean_text(s, 2048) }
pub(crate) fn push_opt(out: &mut Vec<(String, J)>, key: &str, val: Option<J>) { if let Some(v) = val { out.push((key.into(), v)); } }
pub(crate) fn push_str(out: &mut Vec<(String, J)>, src: &J, key: &str) { push_opt(out, key, src.get(key).and_then(clean_str).map(J::Str)); }
pub(crate) fn push_bool(out: &mut Vec<(String, J)>, src: &J, key: &str) { push_opt(out, key, src.get(key).and_then(J::as_bool).map(J::Bool)); }

pub(crate) fn sanitize_tree(v: &J) -> Option<J> {
    match v {
        J::Null | J::Bool(_) | J::Int(_) => Some(v.clone()),
        J::Float(s) => is_clean_text(s, 64).then(|| J::Float(s.clone())),
        J::Str(s) => is_clean_text(s, 16384).then(|| J::Str(s.clone())),
        J::Array(a) => Some(J::Array(a.iter().filter_map(sanitize_tree).collect())),
        J::Object(m) => Some(J::Object(m.iter().filter_map(|(k, val)| {
            is_clean_text(k, 256).then(|| sanitize_tree(val).map(|sv| (k.clone(), sv))).flatten()
        }).collect())),
    }
}

pub(crate) fn sanitize_routing(
    raw: Option<&J>, outbounds: &mut [J], user_rules: &[RouteRule], hints: &XrayRuntimeHints,
) -> Result<Option<J>, StorageError> {
    let (mut out, mut balancers, mut prov) = (Vec::new(), None, Vec::new());
    if let Some(obj) = raw.and_then(J::as_object).filter(|o| !has_duplicate_ci_keys(o)) {
        for key in ["domainMatcher", "domainStrategy"] { push_str_ci(&mut out, obj, key); }
        balancers = find_ci(obj, "balancers").and_then(J::as_array)
            .map(|a| a.iter().filter_map(sanitize_balancer).collect::<Vec<_>>()).filter(|v| !v.is_empty());
        if let Some(arr) = find_ci(obj, "rules").and_then(J::as_array) { prov.extend(arr.iter().filter_map(sanitize_rule)); }
    }
    let target = resolve_proxy_target(outbounds, balancers.as_deref(), Some(&prov));
    if let Some(bv) = balancers { out.push(("balancers".into(), J::Array(bv))); }
    let mut rules_out = vec![build_p0_safety_floor_rule()];
    rules_out.extend(build_ordered_user_rules(user_rules, &target)?);
    rules_out.extend(build_telegram_guard_json(&target));
    rules_out.extend(prov.into_iter().filter(|r| keep_provider_rule(r, hints)));
    if !hints.provider_routing && hints.routing_preset == "blocked" {
        rules_out.push(J::Object(vec![
            ("type".into(), J::Str("field".into())), ("network".into(), J::Str("tcp,udp".into())),
            ("outboundTag".into(), J::Str("direct".into())),
        ]));
    }
    if !out.iter().any(|(k, _)| k == "domainStrategy") { out.push(("domainStrategy".into(), J::Str("IPIfNonMatch".into()))); }
    out.push(("rules".into(), J::Array(rules_out)));
    Ok(Some(J::Object(out)))
}

fn keep_provider_rule(r: &J, hints: &XrayRuntimeHints) -> bool {
    if r.get("inboundTag").is_some() { return true; }
    if !hints.provider_routing { return false; }
    !(hints.routing_preset == "all" && r.get("outboundTag").and_then(J::as_str) == Some("direct") && r.get("protocol").is_none())
}

fn build_ordered_user_rules(rules: &[RouteRule], target: &ProxyTarget) -> Result<Vec<J>, StorageError> {
    let (mut out, mut batch, mut cur): (Vec<J>, Vec<J>, Option<(RouteAction, bool)>) = (Vec::new(), Vec::new(), None);
    let (pk, pv) = target.rule_kv();
    let flush = |out: &mut Vec<J>, (act, is_ip): (RouteAction, bool), b: &mut Vec<J>| {
        if b.is_empty() { return; }
        let (rk, rv) = if act == RouteAction::Proxy { (pk, pv) } else { ("outboundTag", act.as_str()) };
        out.push(J::Object(vec![("type".into(), J::Str("field".into())), ((if is_ip { "ip" } else { "domain" }).into(), J::Array(core::mem::take(b))), (rk.into(), J::Str(rv.into()))]));
    };
    for r in rules {
        let Some((is_ip, val)) = format_route_entry(r)? else { continue };
        let key = (r.action, is_ip);
        if cur.is_some() && cur != Some(key) { flush(&mut out, cur.unwrap(), &mut batch); }
        cur = Some(key);
        batch.push(J::Str(val));
    }
    if let Some(c) = cur { flush(&mut out, c, &mut batch); }
    Ok(out)
}

fn sanitize_rule(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| !has_duplicate_ci_keys(o))?;
    let (mut out, mut matched) = (Vec::new(), false);
    for k in ["type", "outboundTag", "balancerTag"] { push_str_ci(&mut out, obj, k); }
    if !out.iter().any(|(k, _)| k == "outboundTag" || k == "balancerTag") { return None; }
    if let Some(s) = find_ci(obj, "network").and_then(clean_str) { matched = true; out.push(("network".into(), J::Str(s))); }
    for k in ["port", "sourcePort"] {
        let sv = find_ci(obj, k).and_then(|val| match val { J::Int(n) if (0..=65535).contains(n) => Some(J::Int(*n)), _ => clean_str(val).map(J::Str) });
        if sv.is_some() && k == "port" { matched = true; }
        push_opt(&mut out, k, sv);
    }
    if let Some(ips) = find_ci(obj, "ip").and_then(J::as_array) {
        let mut arr = Vec::new();
        for s in ips.iter().filter_map(clean_str) {
            if s.eq_ignore_ascii_case("geoip:private") { arr.extend(PRIVATE_CIDRS.iter().map(|c| J::Str((*c).into()))); } else { arr.push(J::Str(s)); }
        }
        if !arr.is_empty() { matched = true; out.push(("ip".into(), J::Array(arr))); }
    }
    for k in ["domain", "protocol", "inboundTag"] { if let Some(a) = find_ci(obj, k).and_then(clean_str_arr) { matched = true; out.push((k.into(), J::Array(a))); } }
    for k in ["source", "user"] { push_opt(&mut out, k, find_ci(obj, k).and_then(clean_str_arr).map(J::Array)); }
    push_opt(&mut out, "attrs", find_ci(obj, "attrs").and_then(sanitize_tree));
    matched.then_some(J::Object(out))
}

fn sanitize_balancer(v: &J) -> Option<J> {
    let mut out = vec![("tag".into(), J::Str(clean_str(v.get("tag")?)?)), ("selector".into(), J::Array(clean_str_arr(v.get("selector")?)?))];
    push_str(&mut out, v, "fallbackTag");
    push_opt(&mut out, "strategy", v.get("strategy").and_then(sanitize_strategy));
    Some(J::Object(out))
}

fn sanitize_strategy(v: &J) -> Option<J> {
    let k = v.get("type").and_then(J::as_str)?;
    let canon = if k.eq_ignore_ascii_case("random") { "random" } else if k.eq_ignore_ascii_case("roundrobin") { "roundRobin" }
        else if k.eq_ignore_ascii_case("leastping") { "leastPing" } else if k.eq_ignore_ascii_case("leastload") { "leastLoad" } else { return None };
    let mut out = vec![("type".into(), J::Str(canon.into()))];
    if let Some(set) = v.get("settings").filter(|x| x.as_object().is_some()) {
        let mut s_out = Vec::new();
        push_opt(&mut s_out, "expected", set.get("expected").and_then(J::as_i64).filter(|&n| n >= 0).map(J::Int));
        for key in ["maxRTT", "tolerance"] { push_opt(&mut s_out, key, set.get(key).and_then(clean_num_or_str)); }
        push_opt(&mut s_out, "baselines", set.get("baselines").and_then(J::as_array)
            .map(|a| a.iter().filter_map(clean_num_or_str).collect::<Vec<_>>()).filter(|v| !v.is_empty()).map(J::Array));
        push_opt(&mut s_out, "costs", set.get("costs").and_then(J::as_array).map(|a| a.iter().filter_map(|c| {
            let mut co = Vec::new();
            push_str(&mut co, c, "match"); push_bool(&mut co, c, "regexp");
            push_opt(&mut co, "value", c.get("value").and_then(clean_num_or_str));
            (!co.is_empty()).then_some(J::Object(co))
        }).collect::<Vec<_>>()).filter(|v| !v.is_empty()).map(J::Array));
        if !s_out.is_empty() { out.push(("settings".into(), J::Object(s_out))); }
    }
    Some(J::Object(out))
}

fn clean_num_or_str(v: &J) -> Option<J> {
    match v { J::Int(n) => Some(J::Int(*n)), J::Float(s) if is_clean_text(s, 64) => Some(J::Float(s.clone())), _ => clean_str(v).map(J::Str) }
}
