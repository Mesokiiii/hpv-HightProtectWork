//! Persistent Xray TUN-to-SOCKS5 gateway JSON configuration generator.

use crate::storage::config_gen::json_fmt::{push_kv_str, push_kv_u64};
use crate::storage::config_gen::xray_json::validate_loglevel;
use crate::storage::StorageError;

const MIN_TUN_MTU: u16 = 576;
const MAX_TUN_MTU: u16 = 9000;
const MAX_TUN_NAME_LEN: usize = 32;

const TUN_DIRECT_CIDRS: &str = concat!(
    "\"127.0.0.0/8\",\"10.0.0.0/8\",\"172.16.0.0/12\",\"192.168.0.0/16\",",
    "\"169.254.0.0/16\",\"224.0.0.0/4\",\"255.255.255.255/32\",",
    "\"::1/128\",\"fc00::/7\",\"fe80::/10\""
);

/// Generates a minimal, sanitized Xray 26.11.9 TUN gateway JSON config that
/// forwards all non-LAN TCP/UDP traffic from the virtual TUN adapter to the
/// stable loopback SOCKS5 relay on `127.0.0.1:{relay_socks_port}`.
pub fn generate_tun_gateway_config(
    tun_name: &str,
    mtu: u16,
    relay_socks_port: u16,
    loglevel: &str,
) -> Result<String, StorageError> {
    if !is_valid_tun_name(tun_name) {
        return Err(StorageError::InvalidFormat("invalid tun interface name"));
    }
    if !(MIN_TUN_MTU..=MAX_TUN_MTU).contains(&mtu) {
        return Err(StorageError::InvalidFormat("invalid tun MTU"));
    }
    if relay_socks_port == 0 {
        return Err(StorageError::InvalidFormat("invalid relay socks port"));
    }
    let level = validate_loglevel(loglevel)?;

    let mut out = String::with_capacity(640);
    out.push_str("{\"log\":{");
    push_kv_str(&mut out, false, "loglevel", level);
    out.push_str("},\"inbounds\":[{\"tag\":\"tun-in\",\"protocol\":\"tun\",\"settings\":{");
    push_kv_str(&mut out, false, "name", tun_name);
    push_kv_u64(&mut out, true, "MTU", u64::from(mtu));
    push_kv_u64(&mut out, true, "userLevel", 0);
    out.push_str(
        "},\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\",\"tls\",\"quic\"]}}]",
    );

    out.push_str(
        ",\"outbounds\":[{\"tag\":\"relay-socks\",\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"127.0.0.1\",",
    );
    push_kv_u64(&mut out, false, "port", u64::from(relay_socks_port));
    out.push_str("}]}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]");

    out.push_str(",\"routing\":{\"domainStrategy\":\"AsIs\",\"rules\":[{\"type\":\"field\",\"ip\":[");
    out.push_str(TUN_DIRECT_CIDRS);
    out.push_str(
        "],\"outboundTag\":\"direct\"},{\"type\":\"field\",\"network\":\"tcp,udp\",\"outboundTag\":\"relay-socks\"}]}}",
    );
    Ok(out)
}

#[inline]
fn is_valid_tun_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_TUN_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::wire::json_mini::parse_json;

    #[test]
    fn generates_valid_tun_gateway_json() {
        let json = generate_tun_gateway_config("hpw-tun0", 1500, 10808, "warning")
            .expect("valid tun gateway config");
        let parsed = parse_json(&json).expect("valid RFC 8259 JSON");
        assert_eq!(parsed.get("log").and_then(|v| v.get("loglevel")).and_then(|v| v.as_str()), Some("warning"));
        for needle in [
            "\"tag\":\"tun-in\"", "\"protocol\":\"tun\"", "\"name\":\"hpw-tun0\"",
            "\"MTU\":1500", "\"userLevel\":0", "\"tag\":\"relay-socks\"",
            "\"address\":\"127.0.0.1\",\"port\":10808", "\"tag\":\"direct\"",
            "\"domainStrategy\":\"AsIs\"", "\"224.0.0.0/4\"", "\"255.255.255.255/32\"",
            "\"network\":\"tcp,udp\"", "\"outboundTag\":\"relay-socks\"",
        ] {
            assert!(json.contains(needle), "missing {needle} in {json}");
        }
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
