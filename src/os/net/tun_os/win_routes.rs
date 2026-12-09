//! Cross-platform TUN interface polling, IP/DNS config, bypass & split-default routes.

use std::net::Ipv4Addr;
#[cfg(windows)] use std::os::windows::process::CommandExt;
#[cfg(any(windows, target_os = "linux"))] use std::process::{Command, Stdio};
use std::{thread, time::{Duration, Instant}};
use super::hosts::is_public_ipv4;
#[cfg(any(windows, target_os = "linux"))] use crate::os::net::resilience::dns_flush::flush_os_dns_cache;
#[cfg(windows)] const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const POLL_INTERVAL: Duration = Duration::from_millis(40);

/// Polls until OS exposes TUN interface `ifname` and returns its non-zero interface index.
pub fn wait_for_tun_interface(ifname: &str, timeout: Duration) -> Result<u32, String> {
    if ifname.is_empty() || ifname.as_bytes().contains(&0) { return Err("invalid TUN alias".into()); }
    #[cfg(windows)] let probe = {
        use core::mem;
        use super::win_priv::SystemDll;
        use crate::os::win32::ffi::types::{to_wide_null, LPCWSTR};
        type AliasToLuid = unsafe extern "system" fn(LPCWSTR, *mut u64) -> u32;
        type LuidToIndex = unsafe extern "system" fn(*const u64, *mut u32) -> u32;
        let dll = SystemDll::load("iphlpapi.dll").ok_or("failed to load iphlpapi.dll")?;
        let s1 = dll.sym(b"ConvertInterfaceAliasToLuid\0").ok_or("ConvertInterfaceAliasToLuid missing")?;
        let s2 = dll.sym(b"ConvertInterfaceLuidToIndex\0").ok_or("ConvertInterfaceLuidToIndex missing")?;
        let (to_luid, to_idx): (AliasToLuid, LuidToIndex) = unsafe { (mem::transmute_copy(&s1), mem::transmute_copy(&s2)) };
        let wide = to_wide_null(ifname);
        move || -> Option<u32> {
            let (_keep, mut luid, mut idx) = (&dll, 0u64, 0u32);
            let ok = unsafe { to_luid(wide.as_ptr(), &mut luid) } == 0 && unsafe { to_idx(&luid, &mut idx) } == 0;
            (ok && idx != 0).then_some(idx)
        }
    };
    #[cfg(not(windows))] let probe = {
        let path = format!("/sys/class/net/{ifname}/ifindex");
        move || std::fs::read_to_string(&path).ok()?.trim().parse::<u32>().ok().filter(|&i| i != 0)
    };
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(idx) = probe() { return Ok(idx); }
        if Instant::now() >= deadline { return Err(format!("TUN '{ifname}' wait timed out")); }
        thread::sleep(POLL_INTERVAL);
    }
}

/// Assigns static IPv4, MTU, metric, and DNS servers to the TUN interface.
pub fn configure_tun_interface(ifname: &str, ipv4: &str, mask: &str, dns: &[&str], mtu: u16, metric: u32) -> Result<(), String> {
    #[cfg(windows)] {
        let (netsh, nk) = (sys32_bin("netsh.exe"), format!("name={ifname}"));
        run_cmd(&netsh, &["interface", "ip", "set", "address", &nk, "source=static", &format!("addr={ipv4}"), &format!("mask={mask}"), "gateway=none"])?;
        run_cmd(&netsh, &["interface", "ipv4", "set", "interface", ifname, &format!("metric={metric}"), &format!("mtu={mtu}")])?;
        for (i, d) in dns.iter().enumerate() {
            let addr = format!("addr={d}");
            if i == 0 { run_cmd(&netsh, &["interface", "ip", "set", "dns", &nk, "source=static", &addr, "validate=no"])?; }
            else { run_cmd(&netsh, &["interface", "ip", "add", "dns", &nk, &addr, &format!("index={}", i + 1), "validate=no"])?; }
        }
        Ok(())
    }
    #[cfg(target_os = "linux")] {
        let _ = (mask, dns, metric);
        run_cmd("ip", &["addr", "replace", &format!("{ipv4}/30"), "dev", ifname])?;
        run_cmd("ip", &["link", "set", "dev", ifname, "mtu", &mtu.to_string(), "up"])
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    { let _ = (ifname, ipv4, mask, dns, mtu, metric); Err("unsupported platform".into()) }
}

/// Installs `/32` host bypass routes for public server IPv4s via the physical uplink gateway.
pub fn add_bypass_routes(ips: &[Ipv4Addr], gw: [u8; 4], uplink_if: u32) -> Result<Vec<Ipv4Addr>, String> {
    let gw_s = Ipv4Addr::from(gw).to_string();
    let mut added = Vec::new();
    for &ip in ips {
        if !is_public_ipv4(ip) || added.contains(&ip) { continue; }
        let ip_s = ip.to_string();
        #[cfg(windows)] win_route_upsert(&ip_s, "255.255.255.255", &gw_s, "1", &uplink_if.to_string())?;
        #[cfg(target_os = "linux")] {
            let _ = uplink_if;
            if gw == [0, 0, 0, 0] { return Err("missing valid Linux uplink gateway".into()); }
            run_cmd("ip", &["route", "replace", &format!("{ip_s}/32"), "via", &gw_s])?;
        }
        #[cfg(not(any(windows, target_os = "linux")))] { let _ = (&ip_s, &gw_s, uplink_if); return Err("unsupported platform".into()); }
        added.push(ip);
    }
    Ok(added)
}

/// Removes previously installed `/32` host bypass routes (best-effort cleanup).
pub fn remove_bypass_routes(ips: &[Ipv4Addr]) {
    #[cfg(windows)] let route = sys32_bin("route.exe");
    for &ip in ips {
        let ip_s = ip.to_string();
        #[cfg(windows)] let _ = run_cmd(&route, &["delete", &ip_s, "mask", "255.255.255.255"]);
        #[cfg(target_os = "linux")] let _ = run_cmd("ip", &["route", "del", &format!("{ip_s}/32")]);
        #[cfg(not(any(windows, target_os = "linux")))] let _ = ip_s;
    }
}

/// Installs split-default routes (`0.0.0.0/1` + `128.0.0.0/1`) into TUN and flushes OS DNS.
pub fn install_split_default_routes(tun_if_index: u32, tun_gw: &str, metric: u32) -> Result<(), String> {
    #[cfg(windows)] {
        let (m, idx) = (metric.to_string(), tun_if_index.to_string());
        for net in ["0.0.0.0", "128.0.0.0"] {
            if let Err(e) = win_route_upsert(net, "128.0.0.0", tun_gw, &m, &idx) { remove_split_default_routes(); return Err(e); }
        }
        let _ = flush_os_dns_cache(false); Ok(())
    }
    #[cfg(target_os = "linux")] {
        let _ = (tun_if_index, tun_gw, metric);
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
            if let Err(e) = run_cmd("ip", &["route", "replace", cidr, "dev", super::DEFAULT_TUN_NAME]) { remove_split_default_routes(); return Err(e); }
        }
        let _ = flush_os_dns_cache(false); Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    { let _ = (tun_if_index, tun_gw, metric); Err("unsupported platform".into()) }
}

/// Removes split-default routes (`0.0.0.0/1` + `128.0.0.0/1`) and flushes OS DNS cache.
pub fn remove_split_default_routes() {
    #[cfg(windows)] {
        let route = sys32_bin("route.exe");
        for net in ["0.0.0.0", "128.0.0.0"] { let _ = run_cmd(&route, &["delete", net, "mask", "128.0.0.0"]); }
        let _ = flush_os_dns_cache(false);
    }
    #[cfg(target_os = "linux")] {
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] { let _ = run_cmd("ip", &["route", "del", cidr]); }
        let _ = flush_os_dns_cache(false);
    }
}

#[cfg(windows)] fn sys32_bin(name: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
    std::path::PathBuf::from(root).join("System32").join(name)
}
#[cfg(windows)] fn win_route_upsert(dest: &str, mask: &str, gw: &str, metric: &str, if_idx: &str) -> Result<(), String> {
    let route = sys32_bin("route.exe");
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
