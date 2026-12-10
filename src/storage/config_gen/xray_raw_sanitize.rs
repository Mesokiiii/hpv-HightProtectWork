//! Allowlist sanitizer for raw `xray-core` JSON profiles.

use crate::ipc::wire::json_mini::{parse_json, try_to_json_string, JsonVal as J};
use crate::protocol::ServerProfile;
use crate::storage::config_gen::xray_options::XrayRuntimeHints;
use crate::storage::config_gen::xray_raw_guard::{find_ci, has_duplicate_ci_keys, is_safe_public_probe_url, push_bool_ci, push_str_ci, strip_freedom_redirect};
use crate::storage::config_gen::xray_raw_parts::{clean_str, clean_str_arr, is_clean_text, push_opt, sanitize_routing, sanitize_tree};
use crate::storage::store::{route_codec::RouteRule, settings::AppSettings};
use crate::storage::StorageError;

const ALLOWED_PROTOCOLS: &[&str] = &["vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria", "hysteria2", "wireguard", "freedom", "blackhole", "loopback", "dns"];
const SAFE_SOCKOPT: &[&str] = &["tcpKeepAliveInterval", "tcpKeepAliveIdle", "tcpUserTimeout", "dialerProxy", "tcpFastOpen", "tcpNoDelay", "domainStrategy", "tcpMptcp"];
const STREAM_PASSTHROUGH: &[&str] = &["realitySettings", "wsSettings", "grpcSettings", "httpupgradeSettings", "tcpSettings", "kcpSettings", "quicSettings", "hysteriaSettings", "finalmask"];

/// Sanitizes an untrusted raw Xray JSON config stored in `profile.get_extra("xray_json")`.
pub fn sanitize_xray_json_profile(profile: &ServerProfile, settings: &AppSettings, rules: &[RouteRule], loglevel: &str) -> Result<String, StorageError> {
    sanitize_xray_json_with_hints(profile, settings, rules, &XrayRuntimeHints::with_loglevel(loglevel))
}
/// Sanitizes a raw Xray JSON config using trusted [`XrayRuntimeHints`] (preset/Telegram Guard).
pub fn sanitize_xray_json_with_hints(profile: &ServerProfile, settings: &AppSettings, rules: &[RouteRule], hints: &XrayRuntimeHints) -> Result<String, StorageError> {
    let level = hints.validate()?;
    settings.validate()?;
    let raw = profile.get_extra("xray_json").ok_or(StorageError::InvalidFormat("missing xray_json payload"))?;
    let parsed = parse_json(raw).map_err(|_| StorageError::InvalidFormat("invalid xray_json syntax"))?;
    let root_obj = parsed.as_object().ok_or(StorageError::InvalidFormat("xray_json root must be object"))?;
    if has_duplicate_ci_keys(root_obj) { return Err(StorageError::InvalidFormat("duplicate case-variant keys in xray_json")); }
    let mut outbounds: Vec<J> = find_ci(root_obj, "outbounds").and_then(J::as_array).unwrap_or(&[]).iter().filter_map(sanitize_outbound).collect();
    if outbounds.is_empty() { return Err(StorageError::InvalidFormat("xray_json has no valid outbounds")); }
    for (tag, proto) in [("direct", "freedom"), ("block", "blackhole")] {
        if !outbounds.iter().any(|o| o.get("tag").and_then(J::as_str) == Some(tag)) {
            outbounds.push(J::Object(vec![("tag".into(), J::Str(tag.into())), ("protocol".into(), J::Str(proto.into()))]));
        }
    }
    let routing = sanitize_routing(find_ci(root_obj, "routing"), &mut outbounds, rules, hints)?;
    let mut root = vec![
        ("log".into(), J::Object(vec![("loglevel".into(), J::Str(level.into()))])),
        ("inbounds".into(), build_safe_inbounds(settings)?),
        ("outbounds".into(), J::Array(outbounds)),
    ];
    push_opt(&mut root, "dns", find_ci(root_obj, "dns").and_then(sanitize_dns));
    push_opt(&mut root, "routing", routing);
    push_opt(&mut root, "observatory", find_ci(root_obj, "observatory").and_then(sanitize_observatory));
    push_opt(&mut root, "burstObservatory", find_ci(root_obj, "burstObservatory").and_then(sanitize_burst_obs));
    try_to_json_string(&J::Object(root)).map_err(|_| StorageError::InvalidFormat("failed to serialize sanitized xray_json"))
}
fn build_safe_inbounds(s: &AppSettings) -> Result<J, StorageError> {
    let raw = format!(r#"[{{"tag":"socks","listen":"127.0.0.1","port":{},"protocol":"socks","settings":{{"auth":"noauth","udp":true,"ip":"127.0.0.1"}},"sniffing":{{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}}},{{"tag":"http","listen":"127.0.0.1","port":{},"protocol":"http","sniffing":{{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}}}]"#, s.socks_port, s.http_port);
    parse_json(&raw).map_err(|_| StorageError::InvalidFormat("failed to build safe inbounds"))
}
fn sanitize_outbound(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| !has_duplicate_ci_keys(o))?;
    let proto = ALLOWED_PROTOCOLS.iter().copied().find(|p| p.eq_ignore_ascii_case(find_ci(obj, "protocol").and_then(J::as_str).unwrap_or("")))?;
    if let Some(tag) = find_ci(obj, "tag").and_then(J::as_str) {
        if (tag.eq_ignore_ascii_case("direct") && proto != "freedom") || (tag.eq_ignore_ascii_case("block") && proto != "blackhole") { return None; }
    }
    let mut out = Vec::new();
    push_str_ci(&mut out, obj, "tag");
    out.push(("protocol".into(), J::Str(proto.into())));
    push_opt(&mut out, "settings", find_ci(obj, "settings").and_then(|s| if proto == "freedom" { strip_freedom_redirect(s) } else { sanitize_tree(s) }));
    if let Some(ss) = find_ci(obj, "streamSettings").filter(|s| !is_empty_or_null(s)) { out.push(("streamSettings".into(), sanitize_stream(ss, false)?)); }
    for k in ["mux", "proxySettings"] { push_opt(&mut out, k, find_ci(obj, k).and_then(sanitize_tree)); }
    Some(J::Object(out))
}
#[inline] fn is_empty_or_null(v: &J) -> bool { matches!(v, J::Null) || v.as_object().is_some_and(|m| m.is_empty()) }
fn sanitize_stream(v: &J, with_endpoint: bool) -> Option<J> {
    let obj = v.as_object().filter(|o| !has_duplicate_ci_keys(o))?;
    let mut out = Vec::new();
    if with_endpoint {
        push_str_ci(&mut out, obj, "address");
        push_opt(&mut out, "port", find_ci(obj, "port").and_then(J::as_i64).filter(|n| (1..=65535).contains(n)).map(J::Int));
    }
    for k in ["network", "security"] { push_str_ci(&mut out, obj, k); }
    if let Some(ts) = find_ci(obj, "tlsSettings") { out.push(("tlsSettings".into(), sanitize_tls(ts)?)); }
    else if find_ci(obj, "security").and_then(J::as_str).is_some_and(|s| s.eq_ignore_ascii_case("tls")) { out.push(("tlsSettings".into(), J::Object(vec![("allowInsecure".into(), J::Bool(false))]))); }
    for k in ["xhttpSettings", "splithttpSettings"] { if let Some(xv) = find_ci(obj, k).filter(|x| !is_empty_or_null(x)) { out.push((k.into(), sanitize_xhttp(xv)?)); } }
    for &k in STREAM_PASSTHROUGH { push_opt(&mut out, k, find_ci(obj, k).and_then(sanitize_tree)); }
    if let Some(so) = find_ci(obj, "sockopt").and_then(J::as_object) {
        if has_duplicate_ci_keys(so) { return None; }
        let kept: Vec<(String, J)> = SAFE_SOCKOPT.iter().filter_map(|&k| find_ci(so, k).and_then(sanitize_tree).map(|sv| (k.into(), sv))).collect();
        if !kept.is_empty() { out.push(("sockopt".into(), J::Object(kept))); }
    }
    (!out.is_empty()).then_some(J::Object(out))
}
fn sanitize_tls(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| !has_duplicate_ci_keys(o))?;
    let mut out: Vec<(String, J)> = obj.iter().filter_map(|(k, val)| {
        let ban = k.eq_ignore_ascii_case("allowInsecure") || k.eq_ignore_ascii_case("certificates") || k.eq_ignore_ascii_case("disableSystemRoot");
        (!ban && is_clean_text(k, 256)).then(|| sanitize_tree(val).map(|sv| (k.clone(), sv))).flatten()
    }).collect();
    out.push(("allowInsecure".into(), J::Bool(false)));
    Some(J::Object(out))
}
fn sanitize_xhttp(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| !has_duplicate_ci_keys(o))?;
    let mut out = Vec::new();
    for (k, val) in obj.iter().filter(|(k, _)| is_clean_text(k, 256)) {
        if !k.eq_ignore_ascii_case("extra") { if let Some(sv) = sanitize_tree(val) { out.push((k.clone(), sv)); } continue; }
        if is_empty_or_null(val) { continue; }
        let ex_obj = val.as_object().filter(|o| !has_duplicate_ci_keys(o))?;
        let mut ex = Vec::new();
        for (ek, ev) in ex_obj.iter().filter(|(ek, _)| is_clean_text(ek, 256)) {
            if ek.eq_ignore_ascii_case("downloadSettings") {
                if !is_empty_or_null(ev) { ex.push(("downloadSettings".into(), sanitize_stream(ev, true)?)); }
            } else if let Some(sv) = sanitize_tree(ev) { ex.push((ek.clone(), sv)); }
        }
        if !ex.is_empty() { out.push(("extra".into(), J::Object(ex))); }
    }
    (!out.is_empty()).then_some(J::Object(out))
}
fn sanitize_observatory(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| !has_duplicate_ci_keys(o))?;
    let mut out = vec![("subjectSelector".into(), J::Array(clean_str_arr(find_ci(obj, "subjectSelector")?)?))];
    if let Some(u) = find_ci(obj, "probeUrl") { out.push(("probeUrl".into(), J::Str(u.as_str().filter(|s| is_safe_public_probe_url(s))?.into()))); }
    push_str_ci(&mut out, obj, "probeInterval"); push_bool_ci(&mut out, obj, "enableConcurrency");
    Some(J::Object(out))
}
fn sanitize_burst_obs(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| !has_duplicate_ci_keys(o))?;
    let (sel, pc) = (clean_str_arr(find_ci(obj, "subjectSelector")?)?, find_ci(obj, "pingConfig")?.as_object().filter(|o| !has_duplicate_ci_keys(o))?);
    let mut cfg = vec![("destination".into(), J::Str(find_ci(pc, "destination").and_then(J::as_str).filter(|s| is_safe_public_probe_url(s))?.into()))];
    if let Some(c) = find_ci(pc, "connectivity").and_then(J::as_str).filter(|s| s.is_empty() || is_safe_public_probe_url(s)) { cfg.push(("connectivity".into(), J::Str(c.into()))); }
    push_str_ci(&mut cfg, pc, "interval"); push_opt(&mut cfg, "sampling", find_ci(pc, "sampling").and_then(J::as_i64).filter(|&n| n >= 0).map(J::Int)); push_str_ci(&mut cfg, pc, "timeout");
    Some(J::Object(vec![("subjectSelector".into(), J::Array(sel)), ("pingConfig".into(), J::Object(cfg))]))
}
fn is_safe_dns_addr(s: &str) -> bool {
    let b = s.as_bytes();
    if (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://")) || (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://")) { return is_safe_public_probe_url(s); }
    if b.len() >= 14 && b[..14].eq_ignore_ascii_case(b"https+local://") { return is_safe_public_probe_url(&format!("https://{}", &s[14..])); }
    true
}
fn sanitize_dns(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| !has_duplicate_ci_keys(o))?;
    let mut out = Vec::new();
    push_str_ci(&mut out, obj, "queryStrategy");
    push_opt(&mut out, "servers", find_ci(obj, "servers").and_then(J::as_array).map(|a| a.iter().filter_map(|s| {
        if let Some(st) = clean_str(s) { return is_safe_dns_addr(&st).then_some(J::Str(st)); }
        let so_in = s.as_object().filter(|o| !has_duplicate_ci_keys(o))?;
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
