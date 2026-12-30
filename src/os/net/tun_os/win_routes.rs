//! Cross-platform TUN interface IP/DNS config, bypass routes, and split-default routes.

use std::net::Ipv4Addr;
#[cfg(windows)] use std::os::windows::process::CommandExt;
#[cfg(any(windows, target_os = "linux"))] use std::process::{Command, Stdio};
use std::time::Duration;

use super::hosts_ip::is_public_ipv4;
use super::win_luid::{validate_ifname, wait_for_tun_interface_luid};
#[cfg(windows)] use crate::os::net::win_sys32::system32_bin;
#[cfg(any(windows, target_os = "linux"))] use crate::os::net::resilience::dns_flush::flush_os_dns_cache;
#[cfg(windows)] const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Polls until OS exposes TUN interface `ifname` and returns its non-zero interface index.
pub fn wait_for_tun_interface(ifname: &str, timeout: Duration) -> Result<u32, String> {
    wait_for_tun_interface_luid(ifname, timeout).map(|(idx, _)| idx)
}

/// Assigns static IPv4, MTU, metric, and DNS servers to the TUN interface (legacy/Linux path).
pub fn configure_tun_interface(ifname: &str, ipv4: &str, mask: &str, dns: &[&str], mtu: u16, metric: u32) -> Result<(), String> {
    validate_ifname(ifname)?;
    let ip: Ipv4Addr = ipv4.parse().map_err(|_| "invalid TUN ipv4 address".to_string())?;
    let msk: Ipv4Addr = mask.parse().map_err(|_| "invalid TUN ipv4 mask".to_string())?;
    let dns_ips: Vec<Ipv4Addr> = dns.iter()
        .map(|d| d.parse::<Ipv4Addr>().map_err(|_| format!("invalid DNS ipv4: {d}")))
        .collect::<Result<_, _>>()?;
    let (ip_s, msk_s) = (ip.to_string(), msk.to_string());
    #[cfg(windows)] {
        let (netsh, nk) = (system32_bin("netsh.exe"), format!("name={ifname}"));
        run_cmd(&netsh, &["interface", "ip", "set", "address", &nk, "source=static", &format!("addr={ip_s}"), &format!("mask={msk_s}"), "gateway=none"])?;
        run_cmd(&netsh, &["interface", "ipv4", "set", "interface", ifname, &format!("metric={metric}"), &format!("mtu={mtu}")])?;
        for (i, d) in dns_ips.iter().enumerate() {
            let addr = format!("addr={d}");
            if i == 0 { run_cmd(&netsh, &["interface", "ip", "set", "dns", &nk, "source=static", &addr, "validate=no"])?; }
            else { run_cmd(&netsh, &["interface", "ip", "add", "dns", &nk, &addr, &format!("index={}", i + 1), "validate=no"])?; }
        }
        Ok(())
    }
    #[cfg(target_os = "linux")] {
        let _ = (msk_s, dns_ips, metric);
        let bits = u32::from(msk);
        let pfx = bits.leading_ones();
        if pfx == 0 || bits.trailing_zeros() + pfx != 32 { return Err("non-contiguous TUN IPv4 netmask".into()); }
        run_cmd("ip", &["addr", "replace", &format!("{ip_s}/{pfx}"), "dev", ifname])?;
        run_cmd("ip", &["link", "set", "dev", ifname, "mtu", &mtu.to_string(), "up"])
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    { let _ = (ip_s, msk_s, dns_ips, mtu, metric); Err("unsupported platform".into()) }
}

/// Installs `/32` host bypass routes for public server IPv4s via the physical uplink gateway.
pub fn add_bypass_routes(ips: &[Ipv4Addr], gw: [u8; 4], uplink_if: u32) -> Result<Vec<Ipv4Addr>, String> {
    if gw == [0, 0, 0, 0] {
        return Err("missing valid physical uplink gateway (0.0.0.0 on-link rejected)".into());
    }
    let gw_s = Ipv4Addr::from(gw).to_string();
    let mut added = Vec::new();
    for &ip in ips {
        if !is_public_ipv4(ip) || added.contains(&ip) { continue; }
        let ip_s = ip.to_string();
        #[cfg(windows)] win_route_upsert(&ip_s, "255.255.255.255", &gw_s, "1", &uplink_if.to_string())?;
        #[cfg(target_os = "linux")] {
            let _ = uplink_if;
            run_cmd("ip", &["route", "replace", &format!("{ip_s}/32"), "via", &gw_s])?;
        }
        #[cfg(not(any(windows, target_os = "linux")))] { let _ = (&ip_s, &gw_s, uplink_if); return Err("unsupported platform".into()); }
        added.push(ip);
    }
    Ok(added)
}

/// Removes previously installed `/32` host bypass routes (best-effort cleanup).
pub fn remove_bypass_routes(ips: &[Ipv4Addr]) {
    #[cfg(windows)] let route = system32_bin("route.exe");
    for &ip in ips {
        let ip_s = ip.to_string();
        #[cfg(windows)] let _ = run_cmd(&route, &["delete", &ip_s, "mask", "255.255.255.255"]);
        #[cfg(target_os = "linux")] let _ = run_cmd("ip", &["route", "del", &format!("{ip_s}/32")]);
        #[cfg(not(any(windows, target_os = "linux")))] let _ = ip_s;
    }
}

/// Installs split-default routes (`0.0.0.0/1` + `128.0.0.0/1`) into TUN and flushes OS DNS.
pub fn install_split_default_routes(tun_if_index: u32, tun_gw: &str, metric: u32) -> Result<(), String> {
    let gw: Ipv4Addr = tun_gw.parse().map_err(|_| "invalid TUN gateway ipv4".to_string())?;
    let gw_s = gw.to_string();
    #[cfg(windows)] {
        let (m, idx) = (metric.to_string(), tun_if_index.to_string());
        for net in ["0.0.0.0", "128.0.0.0"] {
            if let Err(e) = win_route_upsert(net, "128.0.0.0", &gw_s, &m, &idx) { remove_split_default_routes(); return Err(e); }
        }
        let _ = flush_os_dns_cache(false); Ok(())
    }
    #[cfg(target_os = "linux")] {
        let _ = (gw_s, metric);
        let ifname = super::win_luid::resolve_interface_alias(tun_if_index)
            .ok_or_else(|| format!("cannot resolve interface name for if_index={tun_if_index}"))?;
        validate_ifname(&ifname)?;
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
            if let Err(e) = run_cmd("ip", &["route", "replace", cidr, "dev", &ifname]) { remove_split_default_routes(); return Err(e); }
        }
        let _ = flush_os_dns_cache(false); Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    { let _ = (tun_if_index, gw_s, metric); Err("unsupported platform".into()) }
}

/// Removes split-default routes (`0.0.0.0/1` + `128.0.0.0/1`) and flushes OS DNS cache.
pub fn remove_split_default_routes() {
    #[cfg(windows)] {
        let route = system32_bin("route.exe");
        for net in ["0.0.0.0", "128.0.0.0"] { let _ = run_cmd(&route, &["delete", net, "mask", "128.0.0.0"]); }
        let _ = flush_os_dns_cache(false);
    }
    #[cfg(target_os = "linux")] {
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] { let _ = run_cmd("ip", &["route", "del", cidr]); }
        let _ = flush_os_dns_cache(false);
    }
}

#[cfg(windows)] fn win_route_upsert(dest: &str, mask: &str, gw: &str, metric: &str, if_idx: &str) -> Result<(), String> {
    let route = system32_bin("route.exe");
    let add = ["add", dest, "mask", mask, gw, "metric", metric, "if", if_idx];
    let chg = ["change", dest, "mask", mask, gw, "metric", metric, "if", if_idx];
    run_cmd(&route, &add).or_else(|_| run_cmd(&route, &chg))
}
#[cfg(any(windows, target_os = "linux"))] fn run_cmd<P: AsRef<std::ffi::OsStr>>(prog: P, args: &[&str]) -> Result<(), String> {
    let p = prog.as_ref();
    let mut cmd = Command::new(p);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)] cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd.output().map_err(|e| format!("{} spawn failed: {e}", p.to_string_lossy()))?;
    if out.status.success() { return Ok(()); }
    let (e, s) = (String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&out.stdout));
    Err(format!("{} {:?} failed ({}): {}", p.to_string_lossy(), args, out.status, if e.trim().is_empty() { s.trim() } else { e.trim() }))
}
