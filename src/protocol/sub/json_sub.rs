//! Parser for full Xray JSON subscription bodies (array or single config object).

use crate::ipc::wire::json_mini::{parse_json, try_to_json_string, JsonVal};
use crate::protocol::sub::json_sub_meta::{extract_primary_summary, sanitize_label};
use crate::protocol::uri::{ProxyKind, ServerProfile};

/// Maximum canonical UTF-8 byte length permitted for a single Xray JSON config.
pub const MAX_SINGLE_CONFIG_BYTES: usize = 256 * 1024;

/// Maximum number of profiles permitted in a single JSON subscription array.
pub const MAX_JSON_PROFILES: usize = 256;

/// Attempts to parse a UTF-8 JSON subscription body (either a JSON array of
/// Xray config objects or a single Xray config object) into [`ServerProfile`]s.
///
/// Returns `None` if the input does not start with `[` or `{`, fails JSON
/// syntax parsing, or is a JSON primitive.
pub fn try_parse_json_subscription(text: &str) -> Option<(Vec<ServerProfile>, usize)> {
    let trimmed = text.trim().trim_start_matches('\u{FEFF}').trim();
    if !matches!(trimmed.as_bytes().first(), Some(b'[' | b'{')) {
        return None;
    }

    let root = parse_json(trimmed).ok()?;
    match root {
        JsonVal::Array(items) => {
            if items.len() > MAX_JSON_PROFILES {
                return Some((Vec::new(), items.len()));
            }
            let mut profiles = Vec::with_capacity(items.len());
            let mut skipped = 0usize;
            for (idx, item) in items.iter().enumerate() {
                match parse_single_xray_config(item, idx + 1) {
                    Some(profile) => profiles.push(profile),
                    None => skipped += 1,
                }
            }
            Some((profiles, skipped))
        }
        val @ JsonVal::Object(_) => match parse_single_xray_config(&val, 1) {
            Some(profile) => Some((vec![profile], 0)),
            None => Some((Vec::new(), 1)),
        },
        _ => None,
    }
}

fn parse_single_xray_config(obj: &JsonVal, idx: usize) -> Option<ServerProfile> {
    obj.as_object()?;
    let outbounds = obj.get("outbounds")?.as_array()?;
    if outbounds.is_empty() || !outbounds.iter().any(|o| o.as_object().is_some()) {
        return None;
    }

    let compact = try_to_json_string(obj).ok()?;
    if compact.len() > MAX_SINGLE_CONFIG_BYTES {
        return None;
    }

    let summary = extract_primary_summary(outbounds);
    let mut profile = ServerProfile::new(ProxyKind::XrayJson, summary.host, summary.port);
    profile.name = extract_config_name(obj, idx);
    profile.network = summary.network;
    profile.security = summary.security;
    profile.sni = summary.sni;
    profile.push_extra("xray_json", compact);
    populate_extra_metadata(obj, outbounds, &mut profile);
    profile.finalize_id();
    Some(profile)
}

fn extract_config_name(obj: &JsonVal, idx: usize) -> String {
    for key in ["remarks", "name", "tag"] {
        if let Some(raw) = obj.get(key).and_then(JsonVal::as_str) {
            let clean = sanitize_label(raw);
            if !clean.is_empty() {
                return clean;
            }
        }
    }
    format!("Xray JSON #{idx}")
}

fn populate_extra_metadata(obj: &JsonVal, outbounds: &[JsonVal], profile: &mut ServerProfile) {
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
