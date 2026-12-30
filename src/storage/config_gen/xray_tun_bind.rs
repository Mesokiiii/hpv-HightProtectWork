//! Trusted post-sanitization TUN uplink binding, DNS bootstrap pinning, and DPI fragment wiring.

use std::net::IpAddr;

use crate::ipc::wire::json_mini::{parse_json, try_to_json_string, JsonVal as J};
use crate::storage::config_gen::xray_options::XrayRuntimeHints;
use crate::storage::StorageError;

const DEFAULT_DOH_SERVER: &str = "https://1.1.1.1/dns-query";
const RU_DIRECT_DNS_IPS: &[&str] = &["77.88.8.8/32", "77.88.8.1/32"];

/// Applies trusted runtime hints (`dpi_fragment`, `uplink_interface`, `pinned_hosts`, DNS)
/// to an already-sanitized Xray JSON configuration string.
pub fn apply_runtime_hints_to_json(
    xray_json: &str, hints: &XrayRuntimeHints, dpi_bypass: bool,
) -> Result<String, StorageError> {
    hints.validate()?;
    let (need_frag, need_tun, need_hosts) = (
        hints.effective_dpi_fragment(dpi_bypass), hints.uplink_interface.is_some(), !hints.pinned_hosts.is_empty(),
    );
    if need_frag.is_none() && !need_tun && !need_hosts { return Ok(xray_json.to_owned()); }
    let mut root = parse_json(xray_json).map_err(|_| StorageError::InvalidFormat("failed to parse generated xray json"))?;
    let Some(root_obj) = as_obj_mut(&mut root) else { return Err(StorageError::InvalidFormat("xray json root must be object")); };
    if let Some((packets, length, interval)) = need_frag { inject_dpi_fragment(root_obj, packets, length, interval); }
    let ds = if hints.ipv6 { "UseIP" } else { "UseIPv4" };
    if let Some(ref alias) = hints.uplink_interface {
        bind_outbounds_to_uplink(root_obj, alias.trim(), ds);
        ensure_tun_dns_and_rules(root_obj, &hints.pinned_hosts, ds, hints.routing_preset == "ru-direct", hints.ipv6);
    } else if need_hosts {
        upsert_dns_hosts(root_obj, &hints.pinned_hosts, ds, false);
    }
    try_to_json_string(&root).map_err(|_| StorageError::InvalidFormat("failed to serialize xray json"))
}

fn inject_dpi_fragment(root: &mut Vec<(String, J)>, packets: &str, length: &str, interval: &str) {
    let Some(outs) = obj_get_mut(root, "outbounds").and_then(as_arr_mut) else { return };
    if outs.iter().any(|o| o.as_object().and_then(|oo| obj_str_ci(oo, "tag")).is_some_and(|t| t.eq_ignore_ascii_case("fragment"))) { return; }
    let mut wired = false;
    for out in outs.iter_mut() {
        let Some(o) = as_obj_mut(out) else { continue };
        let proto = obj_str_ci(o, "protocol").unwrap_or("").to_ascii_lowercase();
        if !matches!(proto.as_str(), "vless" | "vmess" | "trojan") { continue; }
        let net = obj_get_ci(o, "streamSettings").and_then(J::as_object)
            .and_then(|s| obj_str_ci(s, "network")).unwrap_or("tcp").to_ascii_lowercase();
        if !matches!(net.as_str(), "tcp" | "raw" | "ws" | "grpc" | "xhttp" | "httpupgrade") { continue; }
        if obj_get_ci(o, "streamSettings").and_then(J::as_object).is_some_and(|ss| {
            obj_get_ci(ss, "finalmask").is_some()
                || obj_get_ci(ss, "sockopt").and_then(J::as_object).and_then(|so| obj_get_ci(so, "dialerProxy")).is_some()
        }) { continue; }
        let so = ensure_object(ensure_object(o, "streamSettings"), "sockopt");
        upsert_kv(so, "dialerProxy", J::Str("fragment".into()));
        wired = true;
    }
    if wired {
        outs.push(J::Object(vec![
            ("tag".into(), J::Str("fragment".into())), ("protocol".into(), J::Str("freedom".into())),
            ("settings".into(), J::Object(vec![("fragment".into(), J::Object(vec![
                ("packets".into(), J::Str(packets.into())), ("length".into(), J::Str(length.into())), ("interval".into(), J::Str(interval.into())),
            ]))])),
        ]));
    }
}

fn bind_outbounds_to_uplink(root: &mut Vec<(String, J)>, alias: &str, ds: &str) {
    let Some(outs) = obj_get_mut(root, "outbounds").and_then(as_arr_mut) else { return };
    for out in outs.iter_mut() {
        let Some(o) = as_obj_mut(out) else { continue };
        let proto = obj_str_ci(o, "protocol").unwrap_or("").to_ascii_lowercase();
        if matches!(proto.as_str(), "blackhole" | "loopback" | "dns") { continue; }
        if proto == "freedom" {
            if let Some(set) = obj_get_mut(o, "settings").and_then(as_obj_mut) { set.retain(|(k, _)| !k.eq_ignore_ascii_case("domainStrategy")); }
        }
        let has_dialer = obj_get_ci(o, "streamSettings").and_then(J::as_object)
            .and_then(|s| obj_get_ci(s, "sockopt")).and_then(J::as_object).and_then(|so| obj_get_ci(so, "dialerProxy")).is_some();
        let so = ensure_object(ensure_object(o, "streamSettings"), "sockopt");
        upsert_kv(so, "domainStrategy", J::Str(ds.into()));
        if !has_dialer { upsert_kv(so, "interface", J::Str(alias.into())); }
    }
}

fn ensure_tun_dns_and_rules(root: &mut Vec<(String, J)>, pinned: &[(String, Vec<IpAddr>)], ds: &str, ru_direct: bool, ipv6: bool) {
    upsert_dns_hosts(root, pinned, ds, true);
    let has_dns_proxy = obj_get(root, "dns").and_then(|d| d.get("tag")).and_then(J::as_str) == Some("dns-proxy");
    let Some(rules) = obj_get_mut(root, "routing").and_then(as_obj_mut)
        .and_then(|ro| obj_get_mut(ro, "rules")).and_then(as_arr_mut) else { return };
    if !ipv6 && !rules.iter().any(|r| r.as_object().is_some_and(|o| {
        obj_str_ci(o, "outboundTag").is_some_and(|t| t.eq_ignore_ascii_case("block"))
            && obj_get_ci(o, "ip").and_then(J::as_array).is_some_and(|a| a.iter().any(|v| v.as_str() == Some("::/0")))
    })) {
        let idx = rules.iter().position(|r| r.as_object().is_some_and(|o| {
            obj_str_ci(o, "network").is_some_and(|n| n.eq_ignore_ascii_case("tcp,udp"))
                && obj_get_ci(o, "ip").is_none() && obj_get_ci(o, "domain").is_none()
        })).unwrap_or_else(|| rules.len().saturating_sub(1));
        rules.insert(idx, J::Object(vec![
            ("type".into(), J::Str("field".into())), ("ip".into(), J::Array(vec![J::Str("::/0".into())])), ("outboundTag".into(), J::Str("block".into())),
        ]));
    }
    if !ru_direct || !has_dns_proxy { return; }
    if let Some(idx) = rules.iter().position(|r| r.get("inboundTag").and_then(J::as_array).is_some_and(|a| a.iter().any(|v| v.as_str() == Some("dns-proxy")))) {
        rules.insert(idx, J::Object(vec![
            ("type".into(), J::Str("field".into())), ("inboundTag".into(), J::Array(vec![J::Str("dns-proxy".into())])),
            ("ip".into(), J::Array(RU_DIRECT_DNS_IPS.iter().map(|s| J::Str((*s).into())).collect())), ("outboundTag".into(), J::Str("direct".into())),
        ]));
    }
}

fn upsert_dns_hosts(root: &mut Vec<(String, J)>, pinned: &[(String, Vec<IpAddr>)], ds: &str, ensure_doh: bool) {
    let dns = ensure_object(root, "dns");
    if ensure_doh {
        upsert_kv(dns, "queryStrategy", J::Str(ds.into()));
        if obj_get(dns, "servers").and_then(J::as_array).is_none_or(|a| a.is_empty()) {
            upsert_kv(dns, "servers", J::Array(vec![J::Str(DEFAULT_DOH_SERVER.into())]));
        }
    }
    if !pinned.is_empty() {
        let hosts = ensure_object(dns, "hosts");
        for (domain, ips) in pinned {
            if ips.is_empty() { continue; }
            let val = if ips.len() == 1 { J::Str(ips[0].to_string()) } else { J::Array(ips.iter().map(|ip| J::Str(ip.to_string())).collect()) };
            upsert_kv(hosts, domain.trim(), val);
        }
    }
}

#[inline] fn as_obj_mut(v: &mut J) -> Option<&mut Vec<(String, J)>> { match v { J::Object(m) => Some(m), _ => None } }
#[inline] fn as_arr_mut(v: &mut J) -> Option<&mut Vec<J>> { match v { J::Array(a) => Some(a), _ => None } }
#[inline] fn obj_get<'a>(obj: &'a [(String, J)], key: &str) -> Option<&'a J> { obj.iter().find(|(k, _)| k == key).map(|(_, v)| v) }
#[inline] fn obj_get_ci<'a>(obj: &'a [(String, J)], key: &str) -> Option<&'a J> { obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v) }
#[inline] fn obj_get_mut<'a>(obj: &'a mut [(String, J)], key: &str) -> Option<&'a mut J> { obj.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v) }
#[inline] fn obj_str_ci<'a>(obj: &'a [(String, J)], key: &str) -> Option<&'a str> { obj_get_ci(obj, key).and_then(J::as_str) }
fn upsert_kv(obj: &mut Vec<(String, J)>, key: &str, val: J) {
    if let Some((_, slot)) = obj.iter_mut().find(|(k, _)| k == key) { *slot = val; } else { obj.push((key.into(), val)); }
}
fn ensure_object<'a>(obj: &'a mut Vec<(String, J)>, key: &str) -> &'a mut Vec<(String, J)> {
    if let Some(pos) = obj.iter().position(|(k, _)| k == key) {
        if !matches!(obj[pos].1, J::Object(_)) { obj[pos].1 = J::Object(Vec::new()); }
        return as_obj_mut(&mut obj[pos].1).unwrap();
    }
    obj.push((key.into(), J::Object(Vec::new())));
    as_obj_mut(&mut obj.last_mut().unwrap().1).unwrap()
}
