//! Public IPv4/IPv6 classification and profile endpoint resolution for TUN bypass & WFP.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

use super::hosts::extract_profile_hosts;
use crate::protocol::ServerProfile;

/// Returns `true` when `ip` is a globally routable public IPv4 address.
///
/// Rejects `0.0.0.0/8`, RFC 1918 private, `100.64.0.0/10` (CGNAT), loopback,
/// link-local, `192.0.0.0/24`, `198.18.0.0/15` (benchmark), multicast, and `240.0.0.0/4`.
#[inline]
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_zero_net = o[0] == 0;
    let is_cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
    let is_ietf_proto = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_benchmark = o[0] == 198 && (o[1] & 0xFE) == 18;
    let is_reserved_high = o[0] >= 240;

    !is_zero_net
        && !ip.is_private()
        && !is_cgnat
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !is_ietf_proto
        && !is_benchmark
        && !ip.is_multicast()
        && !is_reserved_high
}

/// Returns `true` when `ip` is a globally routable public IPv6 address.
///
/// Rejects unspecified, loopback, multicast (`ff00::/8`), ULA (`fc00::/7`),
/// link-local (`fe80::/10`), site-local (`fec0::/10`), and delegates IPv4-mapped
/// (`::ffff:0:0/96`) to [`is_public_ipv4`].
#[inline]
pub fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let s = ip.segments();
    let is_ula = (s[0] & 0xFE00) == 0xFC00;
    let is_link_local = (s[0] & 0xFFC0) == 0xFE80;
    let is_site_local = (s[0] & 0xFFC0) == 0xFEC0;
    let is_v4_compat = s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
    let is_nat64_wkp = s[0] == 0x0064 && s[1] == 0xFF9B && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
    let is_nat64_local = s[0] == 0x0064 && s[1] == 0xFF9B && s[2] == 0x0001;
    let is_discard = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0;
    let is_teredo = s[0] == 0x2001 && s[1] == 0x0000;
    let is_orchid = s[0] == 0x2001 && matches!(s[1] & 0xFFF0, 0x0010 | 0x0020);
    let is_6to4 = s[0] == 0x2002;

    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !is_ula
        && !is_link_local
        && !is_site_local
        && !is_v4_compat
        && !is_nat64_wkp
        && !is_nat64_local
        && !is_discard
        && !is_teredo
        && !is_orchid
        && !is_6to4
}

/// Returns `true` when `ip` is globally routable (IPv4 or IPv6).
#[inline]
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

/// Resolves all remote hosts in `profile` to deduplicated, publicly routable IPv4 & IPv6 addrs.
pub fn resolve_profile_ips(profile: &ServerProfile) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for host in extract_profile_hosts(profile) {
        if let Ok(v4) = host.parse::<Ipv4Addr>() {
            push_public_ip(&mut ips, IpAddr::V4(v4));
            continue;
        }
        if let Ok(v6) = host.parse::<Ipv6Addr>() {
            push_public_ip(&mut ips, IpAddr::V6(v6));
            continue;
        }
        if let Ok(addrs) = (host.as_str(), 443u16).to_socket_addrs() {
            for addr in addrs {
                push_public_ip(&mut ips, addr.ip());
            }
        }
    }
    ips
}

/// Resolves all remote hosts in `profile` to deduplicated, publicly routable IPv4 addresses.
pub fn resolve_profile_ipv4s(profile: &ServerProfile) -> Vec<Ipv4Addr> {
    resolve_profile_ips(profile)
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .collect()
}

#[inline]
fn push_public_ip(ips: &mut Vec<IpAddr>, ip: IpAddr) {
    if is_public_ip(ip) && !ips.contains(&ip) {
        ips.push(ip);
    }
}
