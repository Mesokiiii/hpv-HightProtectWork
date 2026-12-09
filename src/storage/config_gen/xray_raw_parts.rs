//! Routing, balancer, and JSON tree sanitizers for raw Xray JSON profiles.

use crate::ipc::wire::json_mini::JsonVal as J;
use crate::routing::RouteAction;
use crate::storage::config_gen::xray_json::collect_rules_for_action;
use crate::storage::config_gen::xray_raw_guard::{
    build_p0_safety_floor_rule, find_ci, has_duplicate_ci_keys, push_str_ci,
};
use crate::storage::store::route_codec::RouteRule;
use crate::storage::StorageError;

pub(crate) const PRIVATE_CIDRS: &[&str] = &[
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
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

pub(crate) fn sanitize_routing(raw: Option<&J>, user_rules: &[RouteRule]) -> Result<Option<J>, StorageError> {
    let mut out = Vec::new();
    let mut rules_out = vec![build_p0_safety_floor_rule()];
    rules_out.extend(build_user_rules(user_rules)?);
    if let Some(obj) = raw.and_then(J::as_object).filter(|o| !has_duplicate_ci_keys(o)) {
        for key in ["domainMatcher", "domainStrategy"] { push_str_ci(&mut out, obj, key); }
        push_opt(&mut out, "balancers", find_ci(obj, "balancers").and_then(J::as_array)
            .map(|a| a.iter().filter_map(sanitize_balancer).collect::<Vec<_>>()).filter(|v| !v.is_empty()).map(J::Array));
        if let Some(arr) = find_ci(obj, "rules").and_then(J::as_array) { rules_out.extend(arr.iter().filter_map(sanitize_rule)); }
    }
    if !out.iter().any(|(k, _)| k == "domainStrategy") {
        out.push(("domainStrategy".into(), J::Str("IPIfNonMatch".into())));
    }
    out.push(("rules".into(), J::Array(rules_out)));
    Ok(Some(J::Object(out)))
}

fn build_user_rules(rules: &[RouteRule]) -> Result<Vec<J>, StorageError> {
    let mut out = Vec::new();
    for action in [RouteAction::Block, RouteAction::Direct, RouteAction::Proxy] {
        let (domains, ips) = collect_rules_for_action(rules, action)?;
        for (field, vals) in [("domain", domains), ("ip", ips)] {
            if !vals.is_empty() {
                out.push(J::Object(vec![
                    ("type".into(), J::Str("field".into())),
                    (field.into(), J::Array(vals.into_iter().map(J::Str).collect())),
                    ("outboundTag".into(), J::Str(action.as_str().into())),
                ]));
            }
        }
    }
    Ok(out)
}

fn sanitize_rule(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| !has_duplicate_ci_keys(o))?;
    let (mut out, mut matched) = (Vec::new(), false);
    for k in ["type", "outboundTag", "balancerTag"] { push_str_ci(&mut out, obj, k); }
    if !out.iter().any(|(k, _)| k == "outboundTag" || k == "balancerTag") { return None; }
    if let Some(s) = find_ci(obj, "network").and_then(clean_str) { matched = true; out.push(("network".into(), J::Str(s))); }
    for k in ["port", "sourcePort"] {
        let sv = find_ci(obj, k).and_then(|val| match val {
            J::Int(n) if (0..=65535).contains(n) => Some(J::Int(*n)),
            _ => clean_str(val).map(J::Str),
        });
        if sv.is_some() && k == "port" { matched = true; }
        push_opt(&mut out, k, sv);
    }
    if let Some(ips) = find_ci(obj, "ip").and_then(J::as_array) {
        let mut arr = Vec::new();
        for s in ips.iter().filter_map(clean_str) {
            if s.eq_ignore_ascii_case("geoip:private") { arr.extend(PRIVATE_CIDRS.iter().map(|c| J::Str((*c).into()))); }
            else { arr.push(J::Str(s)); }
        }
        if !arr.is_empty() { matched = true; out.push(("ip".into(), J::Array(arr))); }
    }
    for k in ["domain", "protocol", "inboundTag"] {
        if let Some(a) = find_ci(obj, k).and_then(clean_str_arr) { matched = true; out.push((k.into(), J::Array(a))); }
    }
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
    let canon = if k.eq_ignore_ascii_case("random") { "random" }
        else if k.eq_ignore_ascii_case("roundrobin") { "roundRobin" }
        else if k.eq_ignore_ascii_case("leastping") { "leastPing" }
        else if k.eq_ignore_ascii_case("leastload") { "leastLoad" } else { return None };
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
    match v {
        J::Int(n) => Some(J::Int(*n)),
        J::Float(s) if is_clean_text(s, 64) => Some(J::Float(s.clone())),
        _ => clean_str(v).map(J::Str),
    }
}
