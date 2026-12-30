//! Persistent Xray 26.11.9 TUN-to-SOCKS5 gateway JSON configuration generator.

use crate::storage::config_gen::json_fmt::{push_kv_str, push_kv_u64};
use crate::storage::config_gen::xray_json::validate_loglevel;
use crate::storage::StorageError;

const MIN_TUN_MTU: u16 = 576;
const MAX_TUN_MTU: u16 = 9000;
const MAX_TUN_NAME_LEN: usize = 32;

/// Native Xray 26.11.9 TUN IPv4/IPv6 gateway CIDRs (avoids collision with Happ 172.18/19).
pub const NATIVE_TUN_GW_V4: &str = "172.20.0.1/30";
pub const NATIVE_TUN_GW_V6: &str = "fd20::1/126";

/// Priority-0 non-routable loopback/IMDS/multicast/broadcast/TUN-broadcast CIDRs -> `block`.
/// Never route these to `direct` (freedom) or they create infinite TUN feedback loops.
const TUN_BLOCK_CIDRS: &str = concat!(
    "\"0.0.0.0/8\",\"127.0.0.0/8\",\"169.254.169.254/32\",\"224.0.0.0/4\",",
    "\"255.255.255.255/32\",\"172.20.0.3/32\",\"::/128\",\"::1/128\",",
    "\"::ffff:127.0.0.0/104\",\"::ffff:169.254.169.254/128\",\"ff00::/8\""
);

/// Priority-1 private LAN / CGNAT unicast CIDRs -> `direct` (bound to physical NIC by Xray).
const TUN_LAN_DIRECT_CIDRS: &str = concat!(
    "\"10.0.0.0/8\",\"100.64.0.0/10\",\"172.16.0.0/12\",\"192.168.0.0/16\",",
    "\"169.254.0.0/16\",\"fc00::/7\",\"fe80::/10\""
);

/// Generates an IPv4 native Xray 26.11.9 TUN-to-SOCKS5 gateway JSON config forwarding
/// all non-LAN TCP/UDP traffic to `127.0.0.1:{relay_socks_port}`.
pub fn generate_tun_gateway_config(
    tun_name: &str,
    mtu: u16,
    relay_socks_port: u16,
    loglevel: &str,
) -> Result<String, StorageError> {
    generate_native_tun_gateway_config(tun_name, mtu, relay_socks_port, loglevel, false)
}

/// Generates a verified Xray 26.11.9 native Windows TUN gateway JSON config with
/// `autoSystemRoutingTable`, `autoOutboundsInterface`, `autoSystemWfpBlockLeak`,
/// Priority-0 multicast/loopback blackhole, and optional dual-stack IPv6.
pub fn generate_native_tun_gateway_config(
    tun_name: &str,
    mtu: u16,
    relay_socks_port: u16,
    loglevel: &str,
    ipv6: bool,
) -> Result<String, StorageError> {
    validate_tun_params(tun_name, mtu, relay_socks_port)?;
    let level = validate_loglevel(loglevel)?;

    let mut out = String::with_capacity(960);
    out.push_str("{\"log\":{");
    push_kv_str(&mut out, false, "loglevel", level);
    out.push_str("},\"inbounds\":[{\"tag\":\"tun-in\",\"protocol\":\"tun\",\"settings\":{");
    push_kv_str(&mut out, false, "name", tun_name);
    push_kv_str(&mut out, true, "desc", "HPW Tunnel");
    push_kv_u64(&mut out, true, "MTU", u64::from(mtu));
    push_kv_u64(&mut out, true, "userLevel", 0);
    if ipv6 {
        out.push_str(",\"gateway\":[\"172.20.0.1/30\",\"fd20::1/126\"]");
        out.push_str(",\"dns\":[\"1.1.1.1\",\"8.8.8.8\"]");
        out.push_str(",\"autoSystemRoutingTable\":[\"0.0.0.0/0\",\"::/0\"]");
    } else {
        out.push_str(",\"gateway\":[\"172.20.0.1/30\"]");
        out.push_str(",\"dns\":[\"1.1.1.1\",\"8.8.8.8\"]");
        out.push_str(",\"autoSystemRoutingTable\":[\"0.0.0.0/0\"]");
    }
    out.push_str(",\"autoOutboundsInterface\":\"auto\"");
    out.push_str(",\"autoSystemWfpBlockLeak\":[\"dns\",\"misconfigtun\"]");
    out.push_str("},\"sniffing\":{\"enabled\":false}}]");

    out.push_str(
        ",\"outbounds\":[{\"tag\":\"relay-socks\",\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"127.0.0.1\",",
    );
    push_kv_u64(&mut out, false, "port", u64::from(relay_socks_port));
    out.push_str("}]}},{\"tag\":\"direct\",\"protocol\":\"freedom\"},{\"tag\":\"block\",\"protocol\":\"blackhole\"}]");

    out.push_str(",\"routing\":{\"domainStrategy\":\"AsIs\",\"rules\":[{\"type\":\"field\",\"ip\":[");
    out.push_str(TUN_BLOCK_CIDRS);
    out.push_str("],\"outboundTag\":\"block\"},{\"type\":\"field\",\"ip\":[");
    out.push_str(TUN_LAN_DIRECT_CIDRS);
    out.push_str("],\"outboundTag\":\"direct\"}");
    if !ipv6 {
        out.push_str(",{\"type\":\"field\",\"ip\":[\"::/0\"],\"outboundTag\":\"block\"}");
    }
    out.push_str(",{\"type\":\"field\",\"network\":\"tcp,udp\",\"outboundTag\":\"relay-socks\"}]}}");
    Ok(out)
}

fn validate_tun_params(tun_name: &str, mtu: u16, relay_socks_port: u16) -> Result<(), StorageError> {
    if !is_valid_tun_name(tun_name) {
        return Err(StorageError::InvalidFormat("invalid tun interface name"));
    }
    if !(MIN_TUN_MTU..=MAX_TUN_MTU).contains(&mtu) {
        return Err(StorageError::InvalidFormat("invalid tun MTU"));
    }
    if relay_socks_port == 0 {
        return Err(StorageError::InvalidFormat("invalid relay socks port"));
    }
    Ok(())
}

#[inline]
fn is_valid_tun_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_TUN_NAME_LEN
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::wire::json_mini::parse_json;

    #[test]
    fn generates_valid_native_tun_gateway_json_v4_and_v6() {
        let v4 = generate_tun_gateway_config("hpw-tun0", 1500, 10808, "warning").expect("v4 cfg");
        let parsed = parse_json(&v4).expect("valid RFC 8259 JSON");
        assert_eq!(parsed.get("log").and_then(|v| v.get("loglevel")).and_then(|v| v.as_str()), Some("warning"));
        for needle in [
            "\"tag\":\"tun-in\"", "\"protocol\":\"tun\"", "\"name\":\"hpw-tun0\"", "\"MTU\":1500",
            "\"gateway\":[\"172.20.0.1/30\"]", "\"dns\":[\"1.1.1.1\",\"8.8.8.8\"]",
            "\"autoSystemRoutingTable\":[\"0.0.0.0/0\"]", "\"autoOutboundsInterface\":\"auto\"",
            "\"autoSystemWfpBlockLeak\":[\"dns\",\"misconfigtun\"]",
            "\"sniffing\":{\"enabled\":false}", "\"address\":\"127.0.0.1\",\"port\":10808",
            "\"172.20.0.3/32\"", "\"169.254.169.254/32\"", "\"0.0.0.0/8\"",
            "\"::ffff:127.0.0.0/104\"", "\"::/128\"", "\"ff00::/8\"", "\"outboundTag\":\"block\"",
            "\"ip\":[\"::/0\"],\"outboundTag\":\"block\"", "\"100.64.0.0/10\"",
            "\"network\":\"tcp,udp\",\"outboundTag\":\"relay-socks\"",
        ] {
            assert!(v4.contains(needle), "missing {needle} in {v4}");
        }
        let v6 = generate_native_tun_gateway_config("hpw-tun0", 1420, 10808, "info", true).expect("v6 cfg");
        assert!(parse_json(&v6).is_ok());
        assert!(v6.contains("\"fd20::1/126\"") && v6.contains("\"::/0\""));
    }

    #[test]
    fn rejects_invalid_tun_gateway_parameters() {
        assert!(matches!(generate_tun_gateway_config("", 1500, 10808, "warning"), Err(StorageError::InvalidFormat(_))));
        assert!(matches!(generate_tun_gateway_config("bad name", 1500, 10808, "warning"), Err(StorageError::InvalidFormat(_))));
        assert!(matches!(generate_tun_gateway_config(&"a".repeat(33), 1500, 10808, "warning"), Err(StorageError::InvalidFormat(_))));
        assert!(matches!(generate_tun_gateway_config("hpw0", 575, 10808, "warning"), Err(StorageError::InvalidFormat(_))));
        assert!(matches!(generate_tun_gateway_config("hpw0", 9001, 10808, "warning"), Err(StorageError::InvalidFormat(_))));
        assert!(matches!(generate_tun_gateway_config("hpw0", 1500, 0, "warning"), Err(StorageError::InvalidFormat(_))));
        assert!(matches!(generate_tun_gateway_config("hpw0", 1500, 10808, "verbose"), Err(StorageError::InvalidFormat(_))));
    }
}
