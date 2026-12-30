//! Parser for full Xray JSON subscription bodies (array or single config object).

use crate::ipc::wire::json_mini::{parse_json, try_to_json_string, JsonVal};
use crate::protocol::sub::json_sub_extra::{exceeds_json_budget, populate_extra_metadata};
use crate::protocol::sub::json_sub_meta::{extract_primary_summary, sanitize_label};
use crate::protocol::uri::{ProxyKind, ServerProfile};

/// Maximum canonical UTF-8 byte length permitted for a single Xray JSON config.
pub const MAX_SINGLE_CONFIG_BYTES: usize = 256 * 1024;

/// Maximum number of profiles permitted in a single JSON subscription array.
pub const MAX_JSON_PROFILES: usize = 256;

const MAX_RAW_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Attempts to parse a UTF-8 JSON subscription body (either a JSON array of
/// Xray config objects or a single Xray config object) into [`ServerProfile`]s.
///
/// Returns `None` if the input does not start with `[` or `{`, fails JSON
/// syntax parsing, or is a JSON primitive.
pub fn try_parse_json_subscription(text: &str) -> Option<(Vec<ServerProfile>, usize)> {
    let trimmed = text.trim().trim_start_matches('\u{FEFF}').trim();
    let first = *trimmed.as_bytes().first()?;
    if !matches!(first, b'[' | b'{') {
        return None;
    }
    if (first == b'{' && trimmed.len() > MAX_SINGLE_CONFIG_BYTES)
        || trimmed.len() > MAX_RAW_JSON_BYTES
    {
        return Some((Vec::new(), 1));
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
    if exceeds_json_budget(obj, MAX_SINGLE_CONFIG_BYTES) {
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
