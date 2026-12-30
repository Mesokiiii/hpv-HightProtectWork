//! Protected-target guards and reserved CIDR tables for partner `.hpwroute` bundles.

use crate::protocol::sub::ssrf_guard::is_public_host_literal;
use crate::storage::store::route_codec::{
    parse_cidr_v4, parse_cidr_v6, validate_route_rule, RouteMatchKind,
};
use crate::storage::StorageError;

const PROTECTED_HOSTS: &[&str] = &[
    "localhost",
    "hpw-theme.localhost",
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "releases.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

const BLOCKED_V4: &[(u32, u8)] = &[
    (0x0000_0000, 8),  // unspecified
    (0x0A00_0000, 8),  // RFC1918
    (0x6440_0000, 10), // CGNAT 100.64.0.0/10
    (0x7F00_0000, 8),  // loopback
    (0xA9FE_0000, 16), // link-local / IMDS
    (0xAC10_0000, 12), // RFC1918
    (0xC000_0000, 24), // IETF protocol assignments
    (0xC0A8_0000, 16), // RFC1918
    (0xC612_0000, 15), // benchmarking
    (0xE000_0000, 4),  // multicast
    (0xF000_0000, 4),  // reserved + broadcast 255.255.255.255/32
];

const BLOCKED_V6: &[(u128, u8)] = &[
    (0, 128),                                        // ::
    (1, 128),                                        // ::1
    (0xFFFF_0000_0000, 104),                         // ::ffff:0.0.0.0/104
    (0xFFFF_0A00_0000, 104),                         // ::ffff:10.0.0.0/104
    (0xFFFF_6440_0000, 106),                         // ::ffff:100.64.0.0/106
    (0xFFFF_7F00_0000, 104),                         // ::ffff:127.0.0.0/104
    (0xFFFF_A9FE_0000, 112),                         // ::ffff:169.254.0.0/112
    (0xFFFF_AC10_0000, 108),                         // ::ffff:172.16.0.0/108
    (0xFFFF_C0A8_0000, 112),                         // ::ffff:192.168.0.0/112
    (0xFFFF_E000_0000, 100),                         // ::ffff:224.0.0.0/100
    (0xFFFF_F000_0000, 100),                         // ::ffff:240.0.0.0/100
    (0x0064_FF9B_0000_0000_0000_0000_0000_0000, 96), // NAT64 well-known
    (0x0064_FF9B_0001_0000_0000_0000_0000_0000, 48), // NAT64 local-use
    (0x2001_0000_0000_0000_0000_0000_0000_0000, 32), // Teredo
    (0x2002_7F00_0000_0000_0000_0000_0000_0000, 24), // 6to4 loopback
    (0xFC00_0000_0000_0000_0000_0000_0000_0000, 7),  // ULA
    (0xFE80_0000_0000_0000_0000_0000_0000_0000, 10), // link-local
    (0xFEC0_0000_0000_0000_0000_0000_0000_0000, 10), // site-local
    (0xFF00_0000_0000_0000_0000_0000_0000_0000, 8),  // multicast
];

/// Validates rule syntax and blocks protected hosts, private CIDRs, and core processes.
pub(super) fn validate_and_guard(kind: RouteMatchKind, expr: &str) -> Result<(), StorageError> {
    validate_route_rule(kind, expr)?;
    match kind {
        RouteMatchKind::CidrV4 => {
            let (ip, pfx) = parse_cidr_v4(expr)?;
            let ip_u = u32::from_be_bytes(ip);
            if BLOCKED_V4.iter().any(|&(net, np)| overlaps_v4(ip_u, pfx, net, np)) {
                return Err(StorageError::SecurityViolation("protected IPv4 range forbidden".into()));
            }
        }
        RouteMatchKind::CidrV6 => {
            let (ip, pfx) = parse_cidr_v6(expr)?;
            let ip_u = u128::from_be_bytes(ip);
            if BLOCKED_V6.iter().any(|&(net, np)| overlaps_v6(ip_u, pfx, net, np)) {
                return Err(StorageError::SecurityViolation("protected IPv6 range forbidden".into()));
            }
        }
        RouteMatchKind::DomainExact | RouteMatchKind::DomainSuffix | RouteMatchKind::DomainKeyword => {
            let d = expr.trim().trim_matches('.').to_ascii_lowercase();
            let bad = d.is_empty()
                || !is_public_host_literal(&d)
                || match kind {
                    RouteMatchKind::DomainExact => PROTECTED_HOSTS.iter().any(|&p| is_sub_or_eq(&d, p)),
                    RouteMatchKind::DomainSuffix => {
                        PROTECTED_HOSTS.iter().any(|&p| is_sub_or_eq(&d, p) || is_sub_or_eq(p, &d))
                    }
                    RouteMatchKind::DomainKeyword => {
                        PROTECTED_HOSTS.iter().any(|&p| p.contains(&d) || d.contains(p))
                    }
                    _ => false,
                };
            if bad {
                return Err(StorageError::SecurityViolation("protected host rule forbidden".into()));
            }
        }
        RouteMatchKind::Process => {
            let raw_base = expr.trim().rsplit(['/', '\\']).next().unwrap_or("");
            let no_ads = raw_base.split(':').next().unwrap_or("");
            let clean = no_ads
                .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
                .to_ascii_lowercase();
            let stem = clean
                .strip_suffix(".exe")
                .unwrap_or(&clean)
                .trim_end_matches(|c: char| c == '.' || c.is_whitespace());
            if matches!(stem, "new_hpw" | "hpwd" | "hpw-ui" | "hpw-tray" | "xray") {
                return Err(StorageError::SecurityViolation("protected process rule forbidden".into()));
            }
        }
    }
    Ok(())
}

#[inline]
fn overlaps_v4(ip: u32, pfx: u8, net: u32, np: u8) -> bool {
    let k = pfx.min(np);
    k == 0 || (ip & (!0u32 << (32 - k))) == (net & (!0u32 << (32 - k)))
}

#[inline]
fn overlaps_v6(ip: u128, pfx: u8, net: u128, np: u8) -> bool {
    let k = pfx.min(np);
    k == 0 || (ip & (!0u128 << (128 - k))) == (net & (!0u128 << (128 - k)))
}

#[inline]
fn is_sub_or_eq(host: &str, sfx: &str) -> bool {
    host == sfx
        || (host.len() > sfx.len()
            && host.ends_with(sfx)
            && host.as_bytes()[host.len() - sfx.len() - 1] == b'.')
}
