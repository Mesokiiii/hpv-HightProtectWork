//! Case-insensitive profile server host extraction for TUN bypass & WFP allowlisting.

use crate::ipc::wire::json_mini::{parse_json, JsonVal};
use crate::protocol::ServerProfile;

/// Extracts all unique remote server hosts (case-insensitively deduplicated) from a profile.
pub fn extract_profile_hosts(profile: &ServerProfile) -> Vec<String> {
    let mut hosts = Vec::new();
    push_host(&mut hosts, &profile.host);

    let Some(raw_json) = profile.get_extra("xray_json") else {
        return hosts;
    };
    let Ok(root) = parse_json(raw_json) else {
        return hosts;
    };
    let Some(outbounds) = get_ci(&root, "outbounds").and_then(JsonVal::as_array) else {
        return hosts;
    };

    for outbound in outbounds {
        let proto = get_ci(outbound, "protocol").and_then(JsonVal::as_str).unwrap_or("");
        if is_utility_protocol(proto) {
            continue;
        }
        if let Some(settings) = get_ci(outbound, "settings") {
            collect_outbound_settings(&mut hosts, settings);
        }
        if let Some(stream) = get_ci(outbound, "streamSettings") {
            collect_stream_hosts(&mut hosts, stream);
        }
    }
    hosts
}

fn collect_outbound_settings(hosts: &mut Vec<String>, settings: &JsonVal) {
    for arr_key in ["vnext", "servers"] {
        if let Some(items) = get_ci(settings, arr_key).and_then(JsonVal::as_array) {
            for item in items {
                if let Some(addr) = get_ci(item, "address").and_then(JsonVal::as_str) {
                    push_host(hosts, addr);
                }
            }
        }
    }
    if let Some(addr) = get_ci(settings, "address").and_then(JsonVal::as_str) {
        push_host(hosts, addr);
    }
    if let Some(peers) = get_ci(settings, "peers").and_then(JsonVal::as_array) {
        for peer in peers {
            if let Some(ep) = get_ci(peer, "endpoint").and_then(JsonVal::as_str) {
                push_host(hosts, strip_endpoint_port(ep));
            }
        }
    }
}

fn collect_stream_hosts(hosts: &mut Vec<String>, stream: &JsonVal) {
    for key in ["xhttpSettings", "splithttpSettings"] {
        let Some(xh) = get_ci(stream, key) else {
            continue;
        };
        let Some(extra) = get_ci(xh, "extra") else {
            continue;
        };
        let Some(dl) = get_ci(extra, "downloadSettings") else {
            continue;
        };
        if let Some(addr) = get_ci(dl, "address").and_then(JsonVal::as_str) {
            push_host(hosts, addr);
        }
    }
}

#[inline]
fn get_ci<'a>(v: &'a JsonVal, key: &str) -> Option<&'a JsonVal> {
    v.as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, val)| val)
}

#[inline]
fn is_utility_protocol(proto: &str) -> bool {
    proto.eq_ignore_ascii_case("freedom")
        || proto.eq_ignore_ascii_case("blackhole")
        || proto.eq_ignore_ascii_case("loopback")
        || proto.eq_ignore_ascii_case("dns")
}

#[inline]
fn is_placeholder_host(host: &str) -> bool {
    host.is_empty()
        || host.eq_ignore_ascii_case("multi-outbound")
        || host.eq_ignore_ascii_case("xray-json")
        || matches!(host, "0.0.0.0" | "127.0.0.1" | "::" | "::1")
        || host.contains('[')
        || host.contains(']')
}

fn strip_endpoint_port(endpoint: &str) -> &str {
    let trimmed = endpoint.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        return match rest.split_once(']') {
            Some((inner, after))
                if (after.is_empty() || after.starts_with(':'))
                    && !inner.is_empty()
                    && !inner.contains('[') =>
            {
                inner
            }
            _ => trimmed,
        };
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() {
            return host;
        }
    }
    trimmed
}

fn push_host(hosts: &mut Vec<String>, raw: &str) {
    let h = strip_endpoint_port(raw).trim();
    if is_placeholder_host(h) {
        return;
    }
    if !hosts.iter().any(|existing| existing.eq_ignore_ascii_case(h)) {
        hosts.push(h.to_owned());
    }
}
