//! Primary outbound endpoint summary extraction for Xray JSON configs.

use crate::ipc::wire::json_mini::JsonVal;
use crate::protocol::uri::{ascii_eq_ignore_case, parse_host_port};

/// Primary transport summary inferred from the first non-utility outbound.
pub(super) struct PrimarySummary {
    pub host: String,
    pub port: u16,
    pub network: String,
    pub security: String,
    pub sni: String,
}

/// Strips CR, LF, and NUL characters and trims leading/trailing whitespace.
pub(super) fn sanitize_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect();
    cleaned.trim().to_owned()
}

/// Extracts primary endpoint metadata from the first non-utility outbound.
pub(super) fn extract_primary_summary(outbounds: &[JsonVal]) -> PrimarySummary {
    let fallback_host = if outbounds.len() > 1 {
        "multi-outbound"
    } else {
        "xray-json"
    };

    let Some(ob) = outbounds.iter().find(|ob| is_primary_outbound(ob)) else {
        return PrimarySummary {
            host: fallback_host.to_owned(),
            port: 0,
            network: "multi".to_owned(),
            security: "json".to_owned(),
            sni: String::new(),
        };
    };

    let (host, port) = ob
        .get("settings")
        .and_then(extract_endpoint)
        .unwrap_or_else(|| (fallback_host.to_owned(), 0));

    let stream = ob.get("streamSettings");
    let network = stream_field_lower(stream, "network", "multi");
    let security = stream_field_lower(stream, "security", "json");
    let sni = extract_sni(stream);

    PrimarySummary { host, port, network, security, sni }
}

fn is_primary_outbound(ob: &JsonVal) -> bool {
    let Some(proto) = ob.get("protocol").and_then(JsonVal::as_str) else {
        return false;
    };
    let p = proto.trim();
    !p.is_empty()
        && !ascii_eq_ignore_case(p, "freedom")
        && !ascii_eq_ignore_case(p, "blackhole")
        && !ascii_eq_ignore_case(p, "loopback")
        && !ascii_eq_ignore_case(p, "dns")
}

fn stream_field_lower(stream: Option<&JsonVal>, key: &str, fallback: &str) -> String {
    stream
        .and_then(|s| s.get(key))
        .and_then(JsonVal::as_str)
        .map(sanitize_label)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| fallback.to_owned())
}

fn extract_endpoint(settings: &JsonVal) -> Option<(String, u16)> {
    for list_key in ["vnext", "servers"] {
        if let Some(first) = settings
            .get(list_key)
            .and_then(JsonVal::as_array)
            .and_then(|a| a.first())
        {
            if let Some(ep) = extract_addr_port(first) {
                return Some(ep);
            }
        }
    }
    if let Some(ep) = extract_addr_port(settings) {
        return Some(ep);
    }
    let peer = settings.get("peers").and_then(JsonVal::as_array)?.first()?;
    let raw_ep = sanitize_label(peer.get("endpoint").and_then(JsonVal::as_str)?);
    if raw_ep.is_empty() {
        return None;
    }
    parse_host_port(&raw_ep)
        .ok()
        .or_else(|| (!raw_ep.contains(':')).then_some((raw_ep, 0)))
}

fn extract_addr_port(entry: &JsonVal) -> Option<(String, u16)> {
    let host = sanitize_label(entry.get("address").and_then(JsonVal::as_str)?);
    if host.is_empty() {
        return None;
    }
    let port = match entry.get("port") {
        Some(v) => v
            .as_i64()
            .and_then(|n| u16::try_from(n).ok())
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u16>().ok()))
            .unwrap_or(0),
        None => 0,
    };
    Some((host, port))
}

fn extract_sni(stream: Option<&JsonVal>) -> String {
    let Some(s) = stream else {
        return String::new();
    };
    for section in ["tlsSettings", "realitySettings"] {
        if let Some(raw) = s
            .get(section)
            .and_then(|t| t.get("serverName"))
            .and_then(JsonVal::as_str)
        {
            let clean = sanitize_label(raw);
            if !clean.is_empty() {
                return clean;
            }
        }
    }
    String::new()
}
