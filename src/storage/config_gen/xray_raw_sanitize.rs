//! Allowlist sanitizer for raw `xray-core` JSON profiles.

use crate::ipc::wire::json_mini::{parse_json, try_to_json_string, JsonVal as J};
use crate::protocol::sub::ssrf_guard::is_public_host_literal;
use crate::protocol::ServerProfile;
use crate::storage::config_gen::xray_options::XrayRuntimeHints;
use crate::storage::config_gen::xray_raw_checks::{
    check_no_cyclic_dialer_proxies, has_safe_obj_keys, is_reserved_tag, sanitize_passthrough_tree,
    sanitize_proxy_settings, sanitize_reality, validate_outbound_target,
};
use crate::storage::config_gen::xray_raw_guard::{find_ci, push_bool_ci, push_str_ci, strip_freedom_redirect};
use crate::storage::config_gen::xray_raw_obs::{sanitize_burst_obs, sanitize_dns, sanitize_observatory};
use crate::storage::config_gen::xray_raw_parts::{clean_str, clean_str_arr, push_opt, sanitize_routing, sanitize_tree};
use crate::storage::config_gen::xray_telegram::is_utility_outbound;
use crate::storage::store::{route_codec::RouteRule, settings::AppSettings};
use crate::storage::StorageError;

const ALLOWED_PROTOCOLS: &[&str] = &["vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria", "hysteria2", "wireguard", "freedom", "blackhole", "loopback", "dns"];
const SAFE_SOCKOPT: &[&str] = &["tcpKeepAliveInterval", "tcpKeepAliveIdle", "tcpUserTimeout", "dialerProxy", "tcpFastOpen", "tcpNoDelay", "domainStrategy", "tcpMptcp"];
const STREAM_PASSTHROUGH: &[&str] = &["wsSettings", "grpcSettings", "httpupgradeSettings", "tcpSettings", "kcpSettings", "quicSettings", "hysteriaSettings", "finalmask"];
const XHTTP_EXTRA_KEYS: &[&str] = &[
    "headers", "xPaddingBytes", "noGRPCHeader", "noSSEHeader", "scMaxEachPostBytes", "scMinPostsIntervalMs",
    "scMaxBufferedPosts", "scStreamUpServerSecs", "xmux", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader",
    "xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod", "sessionPlacement", "sessionKey",
    "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize",
];
const TLS_STR_KEYS: &[&str] = &["serverName", "fingerprint", "minVersion", "maxVersion", "echConfigList"];

/// Sanitizes an untrusted raw Xray JSON config stored in `profile.get_extra("xray_json")`.
pub fn sanitize_xray_json_profile(profile: &ServerProfile, settings: &AppSettings, rules: &[RouteRule], loglevel: &str) -> Result<String, StorageError> {
    sanitize_xray_json_with_hints(profile, settings, rules, &XrayRuntimeHints::with_loglevel(loglevel))
}

/// Sanitizes a raw Xray JSON config using trusted [`XrayRuntimeHints`] (preset/Telegram Guard).
pub fn sanitize_xray_json_with_hints(profile: &ServerProfile, settings: &AppSettings, rules: &[RouteRule], hints: &XrayRuntimeHints) -> Result<String, StorageError> {
    let level = hints.validate()?;
    settings.validate()?;
    let raw = profile.get_extra("xray_json").ok_or(StorageError::InvalidFormat("missing xray_json test-input"))?;
    let parsed = parse_json(raw).map_err(|_| StorageError::InvalidFormat("invalid xray_json syntax"))?;
    let root_obj = parsed.as_object().ok_or(StorageError::InvalidFormat("xray_json root must be object"))?;
    if !has_safe_obj_keys(root_obj) { return Err(StorageError::InvalidFormat("unsafe or duplicate keys in xray_json")); }
    let (mut outbounds, mut seen_tags) = (Vec::new(), Vec::new());
    for item in find_ci(root_obj, "outbounds").and_then(J::as_array).unwrap_or(&[]) {
        let Some(ob) = sanitize_outbound(item) else { continue; };
        if let Some(low) = ob.as_object().and_then(|o| find_ci(o, "tag")).and_then(J::as_str).map(str::to_ascii_lowercase) {
            if seen_tags.contains(&low) { continue; }
            seen_tags.push(low);
        }
        outbounds.push(ob);
    }
    if outbounds.is_empty() { return Err(StorageError::InvalidFormat("xray_json has no valid outbounds")); }
    if let Some(pos) = outbounds.iter().position(|o| o.as_object().is_some_and(|oo|
        !is_utility_outbound(find_ci(oo, "protocol").and_then(J::as_str).unwrap_or(""), find_ci(oo, "tag").and_then(J::as_str).unwrap_or(""))
    )) {
        if pos > 0 { let proxy = outbounds.remove(pos); outbounds.insert(0, proxy); }
    }
    check_no_cyclic_dialer_proxies(&outbounds)?;
    for (tag, proto) in [("direct", "freedom"), ("block", "blackhole")] {
        outbounds.push(J::Object(vec![("tag".into(), J::Str(tag.into())), ("protocol".into(), J::Str(proto.into()))]));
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
    let obj = v.as_object().filter(|o| has_safe_obj_keys(o))?;
    let proto = ALLOWED_PROTOCOLS.iter().copied().find(|p| p.eq_ignore_ascii_case(find_ci(obj, "protocol").and_then(J::as_str).unwrap_or("")))?;
    let raw_set = find_ci(obj, "settings");
    if !validate_outbound_target(proto, find_ci(obj, "tag").and_then(J::as_str), raw_set) { return None; }
    let mut out = Vec::new();
    push_str_ci(&mut out, obj, "tag"); out.push(("protocol".into(), J::Str(proto.into())));
    push_opt(&mut out, "settings", raw_set.and_then(|s| if proto == "freedom" { strip_freedom_redirect(s) } else { sanitize_tree(s) }));
    if let Some(ss) = find_ci(obj, "streamSettings").filter(|s| !is_empty_or_null(s)) { out.push(("streamSettings".into(), sanitize_stream(ss, false, true)?)); }
    if let Some(ps) = find_ci(obj, "proxySettings").filter(|p| !is_empty_or_null(p)) { out.push(("proxySettings".into(), sanitize_proxy_settings(ps)?)); }
    if let Some(mx) = find_ci(obj, "mux").and_then(J::as_object).filter(|o| has_safe_obj_keys(o)) {
        let mut mo = Vec::new(); push_bool_ci(&mut mo, mx, "enabled");
        for k in ["concurrency", "xudpConcurrency"] { push_opt(&mut mo, k, find_ci(mx, k).and_then(J::as_i64).filter(|&n| (1..=128).contains(&n)).map(J::Int)); }
        push_str_ci(&mut mo, mx, "xudpProxyUDP443");
        if !mo.is_empty() { out.push(("mux".into(), J::Object(mo))); }
    }
    Some(J::Object(out))
}
#[inline] fn is_empty_or_null(v: &J) -> bool { matches!(v, J::Null) || v.as_object().is_some_and(|m| m.is_empty()) }

fn sanitize_stream(v: &J, with_endpoint: bool, allow_download: bool) -> Option<J> {
    let obj = v.as_object().filter(|o| has_safe_obj_keys(o))?;
    let mut out = Vec::new();
    if with_endpoint {
        if let Some(addr_v) = find_ci(obj, "address") { out.push(("address".into(), J::Str(clean_str(addr_v).filter(|a| is_public_host_literal(a))?))); }
        push_opt(&mut out, "port", find_ci(obj, "port").and_then(J::as_i64).filter(|n| (1..=65535).contains(n)).map(J::Int));
    }
    for k in ["network", "security"] { push_str_ci(&mut out, obj, k); }
    if let Some(ts) = find_ci(obj, "tlsSettings") { out.push(("tlsSettings".into(), sanitize_tls(ts)?)); }
    else if find_ci(obj, "security").and_then(J::as_str).is_some_and(|s| s.eq_ignore_ascii_case("tls")) { out.push(("tlsSettings".into(), J::Object(vec![("allowInsecure".into(), J::Bool(false))]))); }
    if let Some(rs) = find_ci(obj, "realitySettings").filter(|r| !is_empty_or_null(r)) { out.push(("realitySettings".into(), sanitize_reality(rs)?)); }
    for k in ["xhttpSettings", "splithttpSettings"] { if let Some(xv) = find_ci(obj, k).filter(|x| !is_empty_or_null(x)) { out.push((k.into(), sanitize_xhttp(xv, allow_download)?)); } }
    for &k in STREAM_PASSTHROUGH { push_opt(&mut out, k, find_ci(obj, k).and_then(|x| sanitize_passthrough_tree(x, 0))); }
    if let Some(so) = find_ci(obj, "sockopt").and_then(J::as_object) {
        if !has_safe_obj_keys(so) { return None; }
        let mut kept = Vec::new();
        for &k in SAFE_SOCKOPT {
            let Some(val) = find_ci(so, k) else { continue; };
            if k == "dialerProxy" { kept.push((k.into(), J::Str(clean_str(val).filter(|t| !is_reserved_tag(t))?))); }
            else if let Some(sv) = sanitize_tree(val) { kept.push((k.into(), sv)); }
        }
        if !kept.is_empty() { out.push(("sockopt".into(), J::Object(kept))); }
    }
    (!out.is_empty()).then_some(J::Object(out))
}

fn sanitize_tls(v: &J) -> Option<J> {
    let obj = v.as_object().filter(|o| has_safe_obj_keys(o))?;
    let mut out = vec![("allowInsecure".into(), J::Bool(false))];
    for &k in TLS_STR_KEYS { push_str_ci(&mut out, obj, k); }
    for k in ["alpn", "pinnedPeerCertificateChainSha256"] { push_opt(&mut out, k, find_ci(obj, k).and_then(clean_str_arr).map(J::Array)); }
    push_bool_ci(&mut out, obj, "rejectUnknownSni");
    Some(J::Object(out))
}

fn sanitize_xhttp(v: &J, allow_download: bool) -> Option<J> {
    let obj = v.as_object().filter(|o| has_safe_obj_keys(o))?;
    let mut out = Vec::new();
    for k in ["host", "path", "mode"] { push_str_ci(&mut out, obj, k); }
    if let Some(val) = find_ci(obj, "extra").filter(|x| !is_empty_or_null(x)) {
        let ex_obj = val.as_object().filter(|o| has_safe_obj_keys(o))?;
        let mut ex = Vec::new();
        for &ek in XHTTP_EXTRA_KEYS { push_opt(&mut ex, ek, find_ci(ex_obj, ek).and_then(sanitize_tree)); }
        if allow_download {
            if let Some(ev) = find_ci(ex_obj, "downloadSettings").filter(|x| !is_empty_or_null(x)) { ex.push(("downloadSettings".into(), sanitize_stream(ev, true, false)?)); }
        }
        if !ex.is_empty() { out.push(("extra".into(), J::Object(ex))); }
    }
    (!out.is_empty()).then_some(J::Object(out))
}
