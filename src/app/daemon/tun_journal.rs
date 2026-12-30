//! TUN gateway uplink discovery, multi-IP journal persistence, and start rollback helpers.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use crate::os::net::resilience::journal::{FLAG_PROXY_MUTATED, FLAG_ROUTES_MUTATED, FLAG_TUN_ACTIVE};
#[cfg(windows)]
use crate::os::net::resilience::win_route::query_best_uplink_v4;
use crate::os::net::resilience::{current_boot_epoch_secs, NetStateJournal};
#[cfg(windows)]
use crate::os::net::tun_os::resolve_interface_alias;
use crate::os::net::tun_os::{
    add_bypass_routes, extract_profile_hosts, remove_bypass_routes, remove_split_default_routes,
    resolve_profile_ips, DEFAULT_TUN_NAME,
};
use crate::protocol::ServerProfile;
use crate::storage::config_gen::CoreSupervisor;

const STALE_TUN_GW: [u8; 4] = [10, 255, 0, 2];
const MAX_JOURNAL_IPS: usize = 16;
const MAX_JOURNAL_IP_BYTES: usize = 256;

/// Resolves all public IPv4/IPv6 bypass targets for `profile`; fails if hosts exist but none resolve.
pub(super) fn resolve_required_bypass_ips(profile: &ServerProfile) -> Result<Vec<IpAddr>, String> {
    let (hosts, ips) = (extract_profile_hosts(profile), resolve_profile_ips(profile));
    if !hosts.is_empty() && ips.is_empty() {
        return Err("TUN bypass failed: no public IP resolved for server host".into());
    }
    Ok(ips)
}

/// Filters `ips` to IPv4 addresses for OS `/32` host bypass route installation/removal.
pub(super) fn ipv4_only(ips: &[IpAddr]) -> Vec<Ipv4Addr> {
    ips.iter().filter_map(|ip| match *ip { IpAddr::V4(v4) => Some(v4), IpAddr::V6(_) => None }).collect()
}

/// Installs `/32` bypass routes one by one so failure rolls back ONLY actually added entries.
pub(super) fn add_bypass_routes_tracked(ips: &[Ipv4Addr], gw: [u8; 4], uplink_if: u32) -> Result<Vec<Ipv4Addr>, String> {
    let mut added = Vec::with_capacity(ips.len());
    for &ip in ips {
        if added.contains(&ip) { continue; }
        match add_bypass_routes(&[ip], gw, uplink_if) {
            Ok(v) => {
                for a in v { if !added.contains(&a) { added.push(a); } }
            }
            Err(e) => {
                if !added.is_empty() { remove_bypass_routes(&added); }
                return Err(e);
            }
        }
    }
    Ok(added)
}

/// Queries the active physical IPv4 uplink `(gateway_v4, if_index, alias)`.
pub(super) fn query_uplink() -> Result<([u8; 4], u32, Option<String>), String> {
    #[cfg(windows)]
    let (gw, idx, alias) = {
        let u = query_best_uplink_v4([1, 1, 1, 1]).map_err(|e| format!("TUN uplink: {e}"))?;
        (u.next_hop_v4, u.interface_index, resolve_interface_alias(u.interface_index))
    };
    #[cfg(target_os = "linux")]
    let (gw, idx, alias) = {
        let u = crate::os::net::resilience::linux_uplink::detect_physical_uplink(Some(DEFAULT_TUN_NAME))
            .map_err(|e| format!("TUN uplink: {e}"))?;
        (u.gateway_v4, 0, Some(u.ifname))
    };
    #[cfg(not(any(windows, target_os = "linux")))]
    let (gw, idx, alias) = ([0; 4], 0, None);

    if gw == STALE_TUN_GW {
        return Err("TUN uplink points to stale TUN gateway 10.255.0.2".into());
    }
    if gw == [0, 0, 0, 0] {
        return Err("TUN uplink points to 0.0.0.0 on-link route (disconnect competing VPN/TUN)".into());
    }
    Ok((gw, idx, alias))
}

/// Persists `net_state.journal` with IPv4-first CSV bypass IPs (preserving prior `orig_proxy_*`).
pub(super) fn write_tun_journal(dir: &Path, profile: &ServerProfile, ips: &[IpAddr], prev_proxy_active: bool) {
    let prev = NetStateJournal::load(dir).ok().flatten();
    let mut flags = FLAG_TUN_ACTIVE | FLAG_ROUTES_MUTATED;
    if prev_proxy_active { flags |= FLAG_PROXY_MUTATED; }
    let (en, srv, byp) = prev.map_or((false, String::new(), String::new()), |j| {
        (j.orig_proxy_enabled, j.orig_proxy_server, j.orig_proxy_bypass)
    });
    let (mut csv, mut total, mut kept) = (String::new(), 0usize, 0usize);
    let ordered = ips.iter().filter(|ip| ip.is_ipv4()).chain(ips.iter().filter(|ip| ip.is_ipv6()));
    for ip in ordered {
        total += 1;
        if kept >= MAX_JOURNAL_IPS { continue; }
        let s = ip.to_string();
        let need = if csv.is_empty() { s.len() } else { 1 + s.len() };
        if csv.len() + need > MAX_JOURNAL_IP_BYTES { continue; }
        if !csv.is_empty() { csv.push(','); }
        csv.push_str(&s);
        kept += 1;
    }
    if kept < total {
        eprintln!("[tun] net_state.journal bypass IP limit reached: recorded {kept}/{total} (max {MAX_JOURNAL_IPS} entries / {MAX_JOURNAL_IP_BYTES}B)");
    }
    let server_ip = if csv.is_empty() {
        if profile.host.chars().count() > 255 {
            eprintln!("[tun] net_state.journal host truncated to 255 chars");
        }
        profile.host.chars().take(255).collect()
    } else { csv };
    if let Err(e) = (NetStateJournal {
        flags, owner_pid: std::process::id(), boot_epoch_secs: current_boot_epoch_secs(),
        tun_ifname: DEFAULT_TUN_NAME.to_owned(), server_ip, server_port: profile.port,
        orig_proxy_enabled: en, orig_proxy_server: srv, orig_proxy_bypass: byp,
    }).save_atomic(dir) {
        eprintln!("[tun] failed to persist net_state.journal: {e}");
    }
}

/// Applies Linux/non-Windows interface IP/DNS & split-default routes (no-op on Windows).
pub(super) fn configure_os_tun_if_needed(if_index: u32, mtu: u16) -> Result<(), String> {
    #[cfg(not(windows))]
    {
        use crate::os::net::tun_os::{
            configure_tun_interface, install_split_default_routes, DEFAULT_TUN_DNS,
            DEFAULT_TUN_GW, DEFAULT_TUN_IPV4, DEFAULT_TUN_MASK, DEFAULT_TUN_METRIC,
        };
        configure_tun_interface(
            DEFAULT_TUN_NAME, DEFAULT_TUN_IPV4, DEFAULT_TUN_MASK, DEFAULT_TUN_DNS, mtu, DEFAULT_TUN_METRIC,
        ).map_err(|e| format!("TUN adapter config: {e}"))?;
        install_split_default_routes(if_index, DEFAULT_TUN_GW, DEFAULT_TUN_METRIC)
            .map_err(|e| format!("TUN split routes: {e}"))?;
    }
    #[cfg(windows)]
    let _ = (if_index, mtu);
    Ok(())
}

/// Rolls back partial TUN startup state on failure and returns `Err(err)`.
pub(super) fn rollback_start(
    dir: &Path, added_v4: &[Ipv4Addr], sup: Option<&mut CoreSupervisor>, keep_journal: bool, err: String,
) -> Result<(u32, u32), String> {
    if let Some(s) = sup { let _ = s.stop(); }
    #[cfg(not(windows))] remove_split_default_routes();
    #[cfg(windows)] let _ = remove_split_default_routes;
    if !added_v4.is_empty() { remove_bypass_routes(added_v4); }
    if !keep_journal { let _ = NetStateJournal::remove(dir); }
    Err(err)
}
