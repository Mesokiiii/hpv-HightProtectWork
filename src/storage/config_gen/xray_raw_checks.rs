//! Strict key, DNS, Reality, outbound target, and dialer-cycle checks for raw Xray JSON.

use std::net::IpAddr;

use crate::ipc::wire::json_mini::JsonVal as J;
use crate::protocol::sub::ssrf_guard::{is_public_host_literal, is_public_ip};
use crate::storage::config_gen::xray_raw_guard::{find_ci, has_duplicate_ci_keys, is_safe_public_probe_url, push_bool_ci, push_str_ci};
use crate::storage::config_gen::xray_raw_parts::{clean_str, is_clean_text, push_opt};
use crate::storage::StorageError;

const RESERVED_TAGS: &[&str] = &["direct", "block"];
const RESERVED_INBOUNDS: &[&str] = &["socks", "http", "socks-in", "http-in", "dns-proxy"];
const PASSTHROUGH_BANNED: &[&str] = &[
    "tlsSettings", "masterKeyLog", "certificates", "disableSystemRoot",
    "echServerKeys", "allowInsecure", "downloadSettings", "sockopt", "proxySettings", "dialerProxy",
];
const REALITY_STR_KEYS: &[&str] = &["serverName", "fingerprint", "publicKey", "shortId", "spiderX", "mldsa65Verify", "pqv", "minClientVer", "maxClientVer"];
const MAX_TREE_DEPTH: usize = 16;

#[inline] pub(crate) fn is_ascii_ident_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 128 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
#[inline] pub(crate) fn has_safe_obj_keys(obj: &[(String, J)]) -> bool {
    obj.iter().all(|(k, _)| is_ascii_ident_key(k)) && !has_duplicate_ci_keys(obj)
}
#[inline] pub(crate) fn is_reserved_tag(s: &str) -> bool { RESERVED_TAGS.iter().any(|r| s.eq_ignore_ascii_case(r)) }
#[inline] pub(crate) fn is_reserved_inbound_tag(s: &str) -> bool { RESERVED_INBOUNDS.iter().any(|r| s.eq_ignore_ascii_case(r)) }
#[inline] pub(crate) fn is_forbidden_selector(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    RESERVED_TAGS.iter().any(|r| low == *r || (low.len() >= 3 && r.starts_with(&low)))
}

/// Allowlists only public `https://` / `https+local://` DoH URLs or public IP literals.
pub(crate) fn is_safe_dns_addr(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || !is_clean_text(t, 2048) { return false; }
    let b = t.as_bytes();
    if b.len() > 8 && b[..8].eq_ignore_ascii_case(b"https://") {
        return is_safe_public_probe_url(t);
    }
    if b.len() > 14 && b[..14].eq_ignore_ascii_case(b"https+local://") {
        return is_safe_public_probe_url(&format!("https://{}", &t[14..]));
    }
    t.parse::<IpAddr>().ok().is_some_and(is_public_ip)
}

/// Validates outbound `tag` and `settings` against reserved hijacks and non-public server addresses.
pub(crate) fn validate_outbound_target(proto: &str, tag: Option<&str>, settings: Option<&J>) -> bool {
    if tag.is_some_and(is_reserved_tag) { return false; }
    if tag.is_some_and(|t| t.eq_ignore_ascii_case("fragment")) && proto != "freedom" { return false; }
    if proto == "dns" && tag.is_some_and(is_reserved_inbound_tag) { return false; }
    let Some(set) = settings else { return proto != "loopback"; };
    let Some(obj) = set.as_object().filter(|o| has_safe_obj_keys(o)) else { return false; };
    match proto {
        "loopback" => find_ci(obj, "inboundTag").and_then(J::as_str)
            .is_some_and(|t| !t.trim().is_empty() && !is_reserved_inbound_tag(t.trim())),
        "dns" => {
            let bad_in = find_ci(obj, "inboundTag").and_then(J::as_str).is_some_and(|t| is_reserved_inbound_tag(t.trim()));
            let bad_addr = find_ci(obj, "address").and_then(J::as_str)
                .is_some_and(|a| !a.parse::<IpAddr>().ok().is_some_and(is_public_ip));
            !bad_in && !bad_addr
        }
        "vless" | "vmess" => check_endpoint_list(obj, "vnext"),
        "trojan" | "shadowsocks" | "socks" | "http" => check_endpoint_list(obj, "servers"),
        "hysteria" | "hysteria2" => find_ci(obj, "address").and_then(J::as_str).is_none_or(is_public_host_literal),
        "wireguard" => find_ci(obj, "peers").and_then(J::as_array).is_none_or(|ps| ps.iter().all(|p| {
            p.as_object().and_then(|po| find_ci(po, "endpoint")).and_then(J::as_str)
                .is_none_or(|ep| extract_ep_host(ep).is_some_and(is_public_host_literal))
        })),
        _ => true,
    }
}

fn check_endpoint_list(obj: &[(String, J)], list_key: &str) -> bool {
    find_ci(obj, list_key).and_then(J::as_array).is_none_or(|items| items.iter().all(|it| {
        it.as_object().filter(|o| has_safe_obj_keys(o))
            .is_some_and(|o| find_ci(o, "address").and_then(J::as_str).is_none_or(is_public_host_literal))
    }))
}

fn extract_ep_host(ep: &str) -> Option<&str> {
    let t = ep.trim();
    if let Some(rest) = t.strip_prefix('[') {
        return Some(rest.split_once(']')?.0);
    }
    Some(t.rsplit_once(':').map_or(t, |(h, _)| h))
}

pub(crate) fn sanitize_proxy_settings(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| has_safe_obj_keys(o))?;
    let tag = clean_str(find_ci(obj, "tag")?)?;
    if is_reserved_tag(&tag) { return None; }
    let mut out = vec![("tag".into(), J::Str(tag))];
    push_bool_ci(&mut out, obj, "transportLayer");
    Some(J::Object(out))
}

pub(crate) fn sanitize_reality(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| has_safe_obj_keys(o))?;
    let mut out = vec![("show".into(), J::Bool(false))];
    for &k in REALITY_STR_KEYS { push_str_ci(&mut out, obj, k); }
    push_opt(&mut out, "maxTimeDiff", find_ci(obj, "maxTimeDiff").and_then(J::as_i64).filter(|&n| n >= 0).map(J::Int));
    Some(J::Object(out))
}

pub(crate) fn sanitize_passthrough_tree(v: &J, depth: usize) -> Option<J> {
    if depth >= MAX_TREE_DEPTH { return None; }
    match v {
        J::Null | J::Bool(_) | J::Int(_) => Some(v.clone()),
        J::Float(s) => is_clean_text(s, 64).then(|| J::Float(s.clone())),
        J::Str(s) => is_clean_text(s, 16384).then(|| J::Str(s.clone())),
        J::Array(a) => Some(J::Array(a.iter().filter_map(|x| sanitize_passthrough_tree(x, depth + 1)).collect())),
        J::Object(m) => {
            if !has_safe_obj_keys(m) || m.iter().any(|(k, _)| PASSTHROUGH_BANNED.iter().any(|b| k.eq_ignore_ascii_case(b))) {
                return None;
            }
            Some(J::Object(m.iter().filter_map(|(k, val)| Some((k.clone(), sanitize_passthrough_tree(val, depth + 1)?))).collect()))
        }
    }
}

/// Rejects self-loops and multi-hop cycles across `dialerProxy` and `proxySettings.tag`.
pub(crate) fn check_no_cyclic_dialer_proxies(outbounds: &[J]) -> Result<(), StorageError> {
    let mut edges: Vec<(String, String)> = Vec::new();
    for o in outbounds {
        let Some(obj) = o.as_object() else { continue; };
        let Some(tag) = find_ci(obj, "tag").and_then(J::as_str).map(str::to_ascii_lowercase) else { continue; };
        if let Some(dp) = find_ci(obj, "streamSettings").and_then(J::as_object)
            .and_then(|ss| find_ci(ss, "sockopt")).and_then(J::as_object)
            .and_then(|so| find_ci(so, "dialerProxy")).and_then(J::as_str)
        { edges.push((tag.clone(), dp.to_ascii_lowercase())); }
        if let Some(pt) = find_ci(obj, "proxySettings").and_then(J::as_object)
            .and_then(|ps| find_ci(ps, "tag")).and_then(J::as_str)
        { edges.push((tag, pt.to_ascii_lowercase())); }
    }
    for (start, _) in &edges {
        let mut stack = vec![start.as_str()];
        let mut seen: Vec<&str> = Vec::new();
        while let Some(cur) = stack.pop() {
            for (from, to) in &edges {
                if from.as_str() != cur { continue; }
                if to == start { return Err(StorageError::InvalidFormat("cyclic dialerProxy chain")); }
                if !seen.contains(&to.as_str()) { seen.push(to.as_str()); stack.push(to.as_str()); }
            }
        }
    }
    Ok(())
}
