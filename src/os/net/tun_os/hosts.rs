//! Profile server host extraction and public IPv4 resolution for TUN bypass routing.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use crate::ipc::wire::json_mini::{parse_json, JsonVal};
use crate::protocol::ServerProfile;

/// Returns `true` when `ip` is a globally routable public IPv4 address for bypass routes.
#[inline]
pub(super) fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
}

/// Extracts all unique remote server hosts (case-insensitively deduplicated) from a profile.
pub fn extract_profile_hosts(profile: &ServerProfile) -> Vec<String> {
    let mut hosts = Vec::new();
    push_host(&mut hosts, &profile.host);

    let Some(raw_json) = profile.get_extra("xray_json") else { return hosts; };
    let Ok(root) = parse_json(raw_json) else { return hosts; };
    let Some(outbounds) = root.get("outbounds").and_then(JsonVal::as_array) else { return hosts; };

    for outbound in outbounds {
        let proto = outbound.get("protocol").and_then(JsonVal::as_str).unwrap_or("");
        if is_utility_protocol(proto) { continue; }
        if let Some(settings) = outbound.get("settings") {
            collect_outbound_settings(&mut hosts, settings);
        }
        if let Some(stream) = get_ci(outbound, "streamSettings") {
            collect_stream_hosts(&mut hosts, stream);
        }
    }
    hosts
}

/// Resolves all remote hosts in `profile` to deduplicated, publicly routable IPv4 addresses.
pub fn resolve_profile_ipv4s(profile: &ServerProfile) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    for host in extract_profile_hosts(profile) {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            push_public_ip(&mut ips, ip);
            continue;
        }
        if host.parse::<Ipv6Addr>().is_ok() { continue; }
        if let Ok(addrs) = (host.as_str(), 443u16).to_socket_addrs() {
            for addr in addrs {
                if let SocketAddr::V4(v4) = addr { push_public_ip(&mut ips, *v4.ip()); }
            }
        }
    }
    ips
}

fn collect_outbound_settings(hosts: &mut Vec<String>, settings: &JsonVal) {
    for arr_key in ["vnext", "servers"] {
        if let Some(items) = settings.get(arr_key).and_then(JsonVal::as_array) {
            for item in items {
                if let Some(addr) = item.get("address").and_then(JsonVal::as_str) {
                    push_host(hosts, addr);
                }
            }
        }
    }
    if let Some(addr) = settings.get("address").and_then(JsonVal::as_str) {
        push_host(hosts, addr);
    }
    if let Some(peers) = settings.get("peers").and_then(JsonVal::as_array) {
        for peer in peers {
            if let Some(ep) = peer.get("endpoint").and_then(JsonVal::as_str) {
                push_host(hosts, strip_endpoint_port(ep));
            }
        }
    }
}

fn collect_stream_hosts(hosts: &mut Vec<String>, stream: &JsonVal) {
    for key in ["xhttpSettings", "splithttpSettings"] {
        let Some(xh) = get_ci(stream, key) else { continue; };
        let Some(extra) = get_ci(xh, "extra") else { continue; };
        let Some(dl) = get_ci(extra, "downloadSettings") else { continue; };
        if let Some(addr) = get_ci(dl, "address").and_then(JsonVal::as_str) {
            push_host(hosts, addr);
        }
    }
}

#[inline]
fn get_ci<'a>(v: &'a JsonVal, key: &str) -> Option<&'a JsonVal> {
    v.as_object()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, val)| val)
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
        || host == "0.0.0.0"
}

fn strip_endpoint_port(endpoint: &str) -> &str {
    let trimmed = endpoint.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        return rest.split_once(']').map_or(trimmed, |(inner, _)| inner);
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() { return host; }
    }
    trimmed
}

fn push_host(hosts: &mut Vec<String>, raw: &str) {
    let h = strip_endpoint_port(raw).trim();
    if is_placeholder_host(h) { return; }
    if !hosts.iter().any(|existing| existing.eq_ignore_ascii_case(h)) {
        hosts.push(h.to_owned());
    }
}

#[inline]
fn push_public_ip(ips: &mut Vec<Ipv4Addr>, ip: Ipv4Addr) {
    if is_public_ipv4(ip) && !ips.contains(&ip) { ips.push(ip); }
}
