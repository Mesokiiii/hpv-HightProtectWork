//! Extra metadata extraction and serialized size budget check for Xray JSON configs.

use crate::ipc::wire::json_mini::JsonVal;
use crate::protocol::sub::json_sub_meta::sanitize_label;
use crate::protocol::uri::ServerProfile;

pub(super) fn exceeds_json_budget(val: &JsonVal, limit: usize) -> bool {
    let mut rem = limit;
    fn walk(v: &JsonVal, rem: &mut usize) -> bool {
        let cost = match v {
            JsonVal::Null => 4,
            JsonVal::Bool(b) => if *b { 4 } else { 5 },
            JsonVal::Int(_) => 20,
            JsonVal::Float(s) => s.len(),
            JsonVal::Str(s) => s.len().saturating_add(2),
            JsonVal::Array(items) => {
                if *rem < 2 { return true; }
                *rem -= 2;
                return items.iter().any(|it| walk(it, rem));
            }
            JsonVal::Object(pairs) => {
                if *rem < 2 { return true; }
                *rem -= 2;
                return pairs.iter().any(|(k, vv)| {
                    let kc = k.len().saturating_add(4);
                    if *rem < kc { return true; }
                    *rem -= kc;
                    walk(vv, rem)
                });
            }
        };
        if *rem < cost { return true; }
        *rem -= cost;
        false
    }
    walk(val, &mut rem)
}

pub(super) fn populate_extra_metadata(obj: &JsonVal, outbounds: &[JsonVal], profile: &mut ServerProfile) {
    profile.push_extra("outbounds_count", outbounds.len().to_string());

    if let Some(routing) = obj.get("routing") {
        if let Some(balancers) = routing.get("balancers").and_then(JsonVal::as_array) {
            if !balancers.is_empty() {
                profile.push_extra("balancers_count", balancers.len().to_string());
                profile.push_extra("balancer_types", collect_balancer_types(balancers));
            }
        }
        if let Some(rules) = routing.get("rules").and_then(JsonVal::as_array) {
            if !rules.is_empty() {
                profile.push_extra("rules_count", rules.len().to_string());
            }
        }
    }

    let has_burst = is_non_null(obj.get("burstObservatory"));
    let has_std = is_non_null(obj.get("observatory"));
    match (has_burst, has_std) {
        (true, true) => profile.push_extra("observatory", "both"),
        (true, false) => profile.push_extra("observatory", "burst"),
        (false, true) => profile.push_extra("observatory", "standard"),
        (false, false) => {}
    }

    if outbounds.iter().any(has_fragment_or_noise) {
        profile.push_extra("has_fragment", "true");
    }
    if obj.get("dns").and_then(JsonVal::as_object).is_some() {
        profile.push_extra("has_dns", "true");
    }
}

fn collect_balancer_types(balancers: &[JsonVal]) -> String {
    let mut types: Vec<String> = Vec::new();
    for b in balancers {
        let raw = b
            .get("strategy")
            .and_then(|s| s.get("type"))
            .and_then(JsonVal::as_str)
            .map(sanitize_label)
            .unwrap_or_default();
        let strat = if raw.is_empty() { "random" } else { raw.as_str() };
        if !types.iter().any(|t| t == strat) {
            types.push(strat.to_owned());
        }
    }
    types.join(",")
}

#[inline]
fn is_non_null(val: Option<&JsonVal>) -> bool {
    matches!(val, Some(v) if !matches!(v, JsonVal::Null))
}

fn has_fragment_or_noise(ob: &JsonVal) -> bool {
    let Some(settings) = ob.get("settings") else {
        return false;
    };
    is_non_null(settings.get("fragment"))
        || is_non_null(settings.get("noise"))
        || is_non_null(settings.get("noises"))
}
