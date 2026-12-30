//! Sanitizers for `observatory`, `burstObservatory`, `dns`, and `routing.balancers`.

use crate::ipc::wire::json_mini::JsonVal as J;
use crate::storage::config_gen::xray_raw_checks::{
    has_safe_obj_keys, is_forbidden_selector, is_reserved_inbound_tag, is_reserved_tag,
    is_safe_dns_addr,
};
use crate::storage::config_gen::xray_raw_guard::{find_ci, is_safe_public_probe_url, push_bool_ci, push_str_ci};
use crate::storage::config_gen::xray_raw_parts::{clean_str, clean_str_arr, is_clean_text, push_opt};

const MAX_LIST_ITEMS: usize = 64;

pub(crate) fn sanitize_observatory(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| has_safe_obj_keys(o))?;
    let mut out = vec![("subjectSelector".into(), J::Array(clean_str_arr(find_ci(obj, "subjectSelector")?)?))];
    if let Some(u) = find_ci(obj, "probeUrl") {
        out.push(("probeUrl".into(), J::Str(u.as_str().filter(|s| is_safe_public_probe_url(s))?.into())));
    }
    push_str_ci(&mut out, obj, "probeInterval");
    push_bool_ci(&mut out, obj, "enableConcurrency");
    Some(J::Object(out))
}

pub(crate) fn sanitize_burst_obs(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| has_safe_obj_keys(o))?;
    let sel = clean_str_arr(find_ci(obj, "subjectSelector")?)?;
    let pc = find_ci(obj, "pingConfig")?.as_object().filter(|o| has_safe_obj_keys(o))?;
    let dest = find_ci(pc, "destination").and_then(J::as_str).filter(|s| is_safe_public_probe_url(s))?;
    let mut cfg = vec![("destination".into(), J::Str(dest.into()))];
    if let Some(c) = find_ci(pc, "connectivity").and_then(J::as_str).filter(|s| s.is_empty() || is_safe_public_probe_url(s)) {
        cfg.push(("connectivity".into(), J::Str(c.into())));
    }
    push_str_ci(&mut cfg, pc, "interval");
    push_opt(&mut cfg, "sampling", find_ci(pc, "sampling").and_then(J::as_i64).filter(|&n| (1..=16).contains(&n)).map(J::Int));
    push_str_ci(&mut cfg, pc, "timeout");
    Some(J::Object(vec![("subjectSelector".into(), J::Array(sel)), ("pingConfig".into(), J::Object(cfg))]))
}

pub(crate) fn sanitize_dns(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| has_safe_obj_keys(o))?;
    if find_ci(obj, "tag").and_then(J::as_str).is_some_and(is_reserved_inbound_tag) { return None; }
    let mut out = Vec::new();
    push_str_ci(&mut out, obj, "queryStrategy");
    push_opt(&mut out, "servers", find_ci(obj, "servers").and_then(J::as_array).map(|a| a.iter().filter_map(|s| {
        if let Some(st) = clean_str(s) { return is_safe_dns_addr(&st).then_some(J::Str(st)); }
        let so_in = s.as_object().filter(|o| has_safe_obj_keys(o))?;
        let mut so = vec![("address".into(), J::Str(clean_str(find_ci(so_in, "address")?).filter(|a| is_safe_dns_addr(a))?))];
        push_opt(&mut so, "port", find_ci(so_in, "port").and_then(J::as_i64).filter(|n| (1..=65535).contains(n)).map(J::Int));
        for k in ["domains", "expectIPs"] { push_opt(&mut so, k, find_ci(so_in, k).and_then(clean_str_arr).map(J::Array)); }
        push_bool_ci(&mut so, so_in, "skipFallback");
        Some(J::Object(so))
    }).collect::<Vec<_>>()).filter(|v| !v.is_empty()).map(J::Array));
    for k in ["disableCache", "disableFallback", "disableFallbackIfMatch"] { push_bool_ci(&mut out, obj, k); }
    push_str_ci(&mut out, obj, "tag");
    (!out.is_empty()).then_some(J::Object(out))
}

pub(crate) fn sanitize_balancer(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| has_safe_obj_keys(o))?;
    let tag = clean_str(find_ci(obj, "tag")?)?;
    if is_reserved_tag(&tag) { return None; }
    let sel = clean_str_arr(find_ci(obj, "selector")?)?;
    if sel.iter().any(|x| x.as_str().is_none_or(is_forbidden_selector)) { return None; }
    let mut out = vec![("tag".into(), J::Str(tag)), ("selector".into(), J::Array(sel))];
    if let Some(fb) = find_ci(obj, "fallbackTag").and_then(clean_str) {
        if is_reserved_tag(&fb) { return None; }
        out.push(("fallbackTag".into(), J::Str(fb)));
    }
    push_opt(&mut out, "strategy", find_ci(obj, "strategy").and_then(sanitize_strategy));
    Some(J::Object(out))
}

fn sanitize_strategy(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| has_safe_obj_keys(o))?;
    let k = find_ci(obj, "type").and_then(J::as_str)?;
    let canon = if k.eq_ignore_ascii_case("random") { "random" } else if k.eq_ignore_ascii_case("roundrobin") { "roundRobin" }
        else if k.eq_ignore_ascii_case("leastping") { "leastPing" } else if k.eq_ignore_ascii_case("leastload") { "leastLoad" } else { return None };
    let mut out = vec![("type".into(), J::Str(canon.into()))];
    if let Some(set) = find_ci(obj, "settings").and_then(J::as_object).filter(|o| has_safe_obj_keys(o)) {
        let mut s_out = Vec::new();
        push_opt(&mut s_out, "expected", find_ci(set, "expected").and_then(J::as_i64).filter(|&n| (1..=64).contains(&n)).map(J::Int));
        for key in ["maxRTT", "tolerance"] { push_opt(&mut s_out, key, find_ci(set, key).and_then(clean_num_or_str)); }
        push_opt(&mut s_out, "baselines", find_ci(set, "baselines").and_then(J::as_array)
            .map(|a| a.iter().take(16).filter_map(clean_num_or_str).collect::<Vec<_>>()).filter(|v| !v.is_empty()).map(J::Array));
        push_opt(&mut s_out, "costs", find_ci(set, "costs").and_then(J::as_array).map(|a| a.iter().take(MAX_LIST_ITEMS).filter_map(|c| {
            let co_in = c.as_object().filter(|o| has_safe_obj_keys(o))?;
            let mut co = Vec::new();
            push_str_ci(&mut co, co_in, "match"); push_bool_ci(&mut co, co_in, "regexp");
            push_opt(&mut co, "value", find_ci(co_in, "value").and_then(clean_num_or_str));
            (!co.is_empty()).then_some(J::Object(co))
        }).collect::<Vec<_>>()).filter(|v| !v.is_empty()).map(J::Array));
        if !s_out.is_empty() { out.push(("settings".into(), J::Object(s_out))); }
    }
    Some(J::Object(out))
}

fn clean_num_or_str(v: &J) -> Option<J> {
    match v { J::Int(n) => Some(J::Int(*n)), J::Float(s) if is_clean_text(s, 64) => Some(J::Float(s.clone())), _ => clean_str(v).map(J::Str) }
}
