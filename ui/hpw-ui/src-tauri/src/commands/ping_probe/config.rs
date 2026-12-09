//! Combined multi-inbound Xray JSON config builder for parallel URLTest probing.

use std::collections::HashSet;

use new_hpw::protocol::ServerProfile;
use new_hpw::storage::config_gen::generate_xray_config_with_loglevel;
use new_hpw::storage::AppSettings;
use serde_json::{json, Map, Value};

/// Builds a combined multi-inbound Xray JSON config for probing `profiles` on `ports`.
///
/// Returns `(config_json, slot_ports)` where `slot_ports[i]` is `Some(port)` if profile `i`
/// yielded a valid proxy outbound.
pub fn build_combined_probe_config(
    profiles: &[&ServerProfile],
    ports: &[u16],
) -> (String, Vec<Option<u16>>) {
    let base_settings = AppSettings::default();
    let mut inbounds: Vec<Value> = Vec::with_capacity(profiles.len());
    let mut outbounds: Vec<Value> = Vec::with_capacity(profiles.len() + 1);
    let mut rules: Vec<Value> = Vec::with_capacity(profiles.len());
    let mut slot_ports: Vec<Option<u16>> = vec![None; profiles.len()];

    for (idx, (&profile, &port)) in profiles.iter().zip(ports.iter()).enumerate() {
        let Ok(raw_json) =
            generate_xray_config_with_loglevel(profile, &base_settings, &[], "error")
        else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<Value>(&raw_json) else {
            continue;
        };
        let Some((entry_tag, mut kept)) = extract_prefixed_outbounds(&parsed, idx) else {
            continue;
        };
        let in_tag = format!("in-{idx}");
        inbounds.push(json!({
            "tag": in_tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "http"
        }));
        outbounds.append(&mut kept);
        rules.push(json!({
            "type": "field",
            "inboundTag": [in_tag],
            "outboundTag": entry_tag
        }));
        slot_ports[idx] = Some(port);
    }

    outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));
    let root = json!({
        "log": { "loglevel": "error" },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "domainStrategy": "AsIs", "rules": rules }
    });
    (root.to_string(), slot_ports)
}

fn extract_prefixed_outbounds(cfg: &Value, idx: usize) -> Option<(String, Vec<Value>)> {
    let arr = cfg.get("outbounds")?.as_array()?;
    let entry_i = arr.iter().position(|ob| {
        let proto = ob.get("protocol").and_then(Value::as_str).unwrap_or("");
        !matches!(
            proto.to_ascii_lowercase().as_str(),
            "freedom" | "blackhole" | "dns" | "loopback" | ""
        )
    })?;

    let mut needed: HashSet<usize> = HashSet::new();
    let mut stack = vec![entry_i];
    while let Some(cur) = stack.pop() {
        if !needed.insert(cur) {
            continue;
        }
        if let Some(dialer) = arr[cur]
            .get("streamSettings")
            .and_then(|s| s.get("sockopt"))
            .and_then(|s| s.get("dialerProxy"))
            .and_then(Value::as_str)
        {
            if let Some(t) = arr.iter().position(|o| o.get("tag").and_then(Value::as_str) == Some(dialer)) {
                stack.push(t);
            }
        }
    }

    let prefix = format!("p{idx}_");
    let mut sorted: Vec<usize> = needed.into_iter().collect();
    sorted.sort_unstable();

    let mut out = Vec::with_capacity(sorted.len());
    let mut entry_tag = String::new();
    for pos in sorted {
        let mut obj: Map<String, Value> = arr[pos].as_object()?.clone();
        let orig_tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("ob{pos}"));
        let new_tag = format!("{prefix}{orig_tag}");
        if pos == entry_i {
            entry_tag = new_tag.clone();
        }
        obj.insert("tag".into(), Value::String(new_tag));

        if let Some(sockopt) = obj
            .get_mut("streamSettings")
            .and_then(Value::as_object_mut)
            .and_then(|s| s.get_mut("sockopt"))
            .and_then(Value::as_object_mut)
        {
            if let Some(dp) = sockopt.get("dialerProxy").and_then(Value::as_str) {
                sockopt.insert("dialerProxy".into(), Value::String(format!("{prefix}{dp}")));
            }
        }
        out.push(Value::Object(obj));
    }
    (!entry_tag.is_empty()).then_some((entry_tag, out))
}
