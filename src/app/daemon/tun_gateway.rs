//! Persistent Xray TUN-to-SOCKS5 gateway lifecycle manager across seamless A/B switches.

use std::{net::Ipv4Addr, path::{Path, PathBuf}, time::Duration};
use super::secret_redact::redact_sensitive_text;
use crate::os::net::resilience::journal::{FLAG_PROXY_MUTATED, FLAG_ROUTES_MUTATED, FLAG_TUN_ACTIVE};
#[cfg(windows)] use crate::os::net::resilience::win_route::query_best_uplink_v4;
use crate::os::net::resilience::{current_boot_epoch_secs, NetStateJournal};
use crate::os::net::tun_os::{
    add_bypass_routes, configure_tun_interface, extract_profile_hosts, has_wintun_dll, install_split_default_routes,
    is_process_elevated, remove_bypass_routes, remove_split_default_routes, resolve_profile_ipv4s, wait_for_tun_interface,
    DEFAULT_TUN_DNS, DEFAULT_TUN_GW, DEFAULT_TUN_IPV4, DEFAULT_TUN_MASK, DEFAULT_TUN_METRIC, DEFAULT_TUN_NAME,
};
use crate::protocol::ServerProfile;
use crate::storage::config_gen::{generate_tun_gateway_config, CoreSupervisor, SupervisorConfig};
const STALE_TUN_GW: [u8; 4] = [10, 255, 0, 2];

/// Persistent Wintun/Linux TUN `xray` process + OS routes + bypass routes across A/B switches.
pub(super) struct TunGateway {
    supervisor: Option<CoreSupervisor>,
    active: bool,
    if_index: u32,
    uplink_gw: [u8; 4],
    uplink_if: u32,
    relay_socks_port: u16,
    bypass_ips: Vec<Ipv4Addr>,
}
impl TunGateway {
    #[inline] pub(super) const fn new() -> Self {
        Self { supervisor: None, active: false, if_index: 0, uplink_gw: [0; 4], uplink_if: 0, relay_socks_port: 0, bypass_ips: Vec::new() }
    }
    #[inline] pub(super) fn is_active(&self) -> bool { self.active }
    pub(super) fn is_running(&mut self) -> bool { self.supervisor.as_mut().is_some_and(CoreSupervisor::is_running) }
    pub(super) fn check_prerequisites(xray_exe: &Path) -> Result<(), String> {
        if !is_process_elevated() {
            return Err("TUN_NEEDS_ADMIN: Для режима TUN (весь трафик, Telegram, игры) нужны права администратора".into());
        }
        if !has_wintun_dll(xray_exe) {
            #[cfg(target_os = "linux")] return Err("TUN_NO_WINTUN: Не найден системный драйвер /dev/net/tun".into());
            #[cfg(not(target_os = "linux"))] return Err("TUN_NO_WINTUN: Не найден драйвер wintun.dll рядом с приложением".into());
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn ensure_started(
        &mut self, dir: &Path, xray_exe: &Path, allowed_dirs: &[PathBuf], sha3: [u8; 64],
        profile: &ServerProfile, relay_socks_port: u16, mtu: u16, prev_proxy_active: bool,
    ) -> Result<(u32, u32), String> {
        if self.active && self.relay_socks_port == relay_socks_port && self.is_running() {
            if let Some(pid) = self.supervisor.as_ref().and_then(CoreSupervisor::pid) { return Ok((pid, self.if_index)); }
        }
        if self.active || self.supervisor.is_some() { self.stop(None); }
        Self::check_prerequisites(xray_exe)?;
        let (uplink_gw, uplink_if) = query_uplink()?;
        let ips = resolve_required_bypass_ips(profile)?;
        write_tun_journal(dir, profile, &ips, prev_proxy_active);
        let added = add_bypass_routes(&ips, uplink_gw, uplink_if).map_err(|e| {
            remove_bypass_routes(&ips);
            if !prev_proxy_active { let _ = NetStateJournal::remove(dir); }
            format!("TUN bypass routes failed: {e}")
        })?;
        let eff_mtu = if (576..=9000).contains(&mtu) { mtu } else { 1500 };
        let tun_json = match generate_tun_gateway_config(DEFAULT_TUN_NAME, eff_mtu, relay_socks_port, "warning") {
            Ok(j) => j, Err(e) => return rollback_start(dir, &added, None, prev_proxy_active, format!("TUN config: {e}")),
        };
        let cfg = SupervisorConfig { exe_path: xray_exe.to_path_buf(), allowed_dirs: allowed_dirs.to_vec(), expected_sha3_512: sha3, config_path: dir.join("active_xray_tun.json") };
        let mut sup = CoreSupervisor::new();
        let pid = match sup.start(&cfg, &tun_json) {
            Ok(p) => p, Err(e) => return rollback_start(dir, &added, None, prev_proxy_active, format!("TUN xray launch: {e}")),
        };
        let if_index = match wait_for_tun_interface(DEFAULT_TUN_NAME, Duration::from_secs(4)) {
            Ok(idx) if sup.is_running() => idx,
            res => {
                let reason = match res { Ok(_) => "xray exited after adapter creation".into(), Err(e) => format!("({}): {e}", if sup.is_running() { "running" } else { "exited" }) };
                let tail = redact_sensitive_text(&sup.read_log_tail(320).unwrap_or_default(), &[]);
                let msg = if tail.is_empty() { format!("TUN adapter {reason}") } else { format!("TUN adapter {reason}; log: {tail}") };
                return rollback_start(dir, &added, Some(&mut sup), prev_proxy_active, msg);
            }
        };
        if let Err(e) = configure_tun_interface(DEFAULT_TUN_NAME, DEFAULT_TUN_IPV4, DEFAULT_TUN_MASK, DEFAULT_TUN_DNS, eff_mtu, DEFAULT_TUN_METRIC) {
            return rollback_start(dir, &added, Some(&mut sup), prev_proxy_active, format!("TUN adapter config: {e}"));
        }
        if let Err(e) = install_split_default_routes(if_index, DEFAULT_TUN_GW, DEFAULT_TUN_METRIC) {
            return rollback_start(dir, &added, Some(&mut sup), prev_proxy_active, format!("TUN split routes: {e}"));
        }
        (self.supervisor, self.active, self.if_index, self.uplink_gw, self.uplink_if, self.relay_socks_port, self.bypass_ips) =
            (Some(sup), true, if_index, uplink_gw, uplink_if, relay_socks_port, added);
        Ok((pid, if_index))
    }
    pub(super) fn prepare_bypass_for_switch(&mut self, profile: &ServerProfile) -> Result<(Vec<Ipv4Addr>, Vec<Ipv4Addr>), String> {
        let target = resolve_required_bypass_ips(profile)?;
        let new_ips: Vec<Ipv4Addr> = target.iter().copied().filter(|ip| !self.bypass_ips.contains(ip)).collect();
        let added = add_bypass_routes(&new_ips, self.uplink_gw, self.uplink_if)
            .map_err(|e| { remove_bypass_routes(&new_ips); format!("TUN switch bypass failed: {e}") })?;
        self.bypass_ips.extend_from_slice(&added);
        Ok((target, added))
    }
    pub(super) fn commit_bypass_after_switch(&mut self, dir: &Path, profile: &ServerProfile, keep_ips: &[Ipv4Addr], prev_proxy_active: bool) {
        let stale: Vec<Ipv4Addr> = self.bypass_ips.iter().copied().filter(|ip| !keep_ips.contains(ip)).collect();
        if !stale.is_empty() { remove_bypass_routes(&stale); }
        self.bypass_ips.retain(|ip| keep_ips.contains(ip));
        write_tun_journal(dir, profile, &self.bypass_ips, prev_proxy_active);
    }
    pub(super) fn refresh_journal(&self, dir: &Path, profile: &ServerProfile, prev_proxy_active: bool) {
        write_tun_journal(dir, profile, &self.bypass_ips, prev_proxy_active);
    }
    pub(super) fn rollback_bypass_after_failed_switch(&mut self, added_new_ips: &[Ipv4Addr]) {
        if !added_new_ips.is_empty() { remove_bypass_routes(added_new_ips); }
        self.bypass_ips.retain(|ip| !added_new_ips.contains(ip));
    }
    pub(super) fn stop(&mut self, dir: Option<&Path>) {
        if !self.active && self.bypass_ips.is_empty() && self.supervisor.is_none() { return; }
        remove_split_default_routes();
        if !self.bypass_ips.is_empty() { remove_bypass_routes(&self.bypass_ips); self.bypass_ips.clear(); }
        if let Some(mut sup) = self.supervisor.take() { let _ = sup.stop(); }
        (self.active, self.if_index, self.relay_socks_port) = (false, 0, 0);
        if let Some(d) = dir { let _ = NetStateJournal::remove(d); }
    }
}
impl Drop for TunGateway { fn drop(&mut self) { self.stop(None); } }
fn resolve_required_bypass_ips(profile: &ServerProfile) -> Result<Vec<Ipv4Addr>, String> {
    let (hosts, ips) = (extract_profile_hosts(profile), resolve_profile_ipv4s(profile));
    if !hosts.is_empty() && ips.is_empty() { return Err("TUN bypass failed: no public IPv4 resolved for server host".into()); }
    Ok(ips)
}
fn query_uplink() -> Result<([u8; 4], u32), String> {
    #[cfg(windows)] let (gw, idx) = { let u = query_best_uplink_v4([1, 1, 1, 1]).map_err(|e| format!("TUN uplink: {e}"))?; (u.next_hop_v4, u.interface_index) };
    #[cfg(target_os = "linux")] let (gw, idx) = { let u = crate::os::net::resilience::linux_uplink::detect_physical_uplink(Some(DEFAULT_TUN_NAME)).map_err(|e| format!("TUN uplink: {e}"))?; (u.gateway_v4, 0) };
    #[cfg(not(any(windows, target_os = "linux")))] let (gw, idx) = ([0; 4], 0);
    if gw == STALE_TUN_GW { return Err("TUN uplink points to stale TUN gateway 10.255.0.2".into()); }
    Ok((gw, idx))
}
fn write_tun_journal(dir: &Path, profile: &ServerProfile, ips: &[Ipv4Addr], prev_proxy_active: bool) {
    let prev = if prev_proxy_active { NetStateJournal::load(dir).ok().flatten() } else { None };
    let mut flags = FLAG_TUN_ACTIVE | FLAG_ROUTES_MUTATED;
    let (en, srv, byp) = match prev {
        Some(j) if (j.flags & FLAG_PROXY_MUTATED) != 0 => { flags |= FLAG_PROXY_MUTATED; (j.orig_proxy_enabled, j.orig_proxy_server, j.orig_proxy_bypass) }
        _ => (false, String::new(), String::new()),
    };
    let mut csv = String::new();
    for ip in ips.iter().take(16) { let s = ip.to_string(); if !csv.is_empty() { if csv.len() + 1 + s.len() > 256 { break; } csv.push(','); } csv.push_str(&s); }
    let server_ip = if csv.is_empty() { profile.host.chars().take(255).collect() } else { csv };
    let _ = NetStateJournal { flags, owner_pid: std::process::id(), boot_epoch_secs: current_boot_epoch_secs(), tun_ifname: DEFAULT_TUN_NAME.to_owned(), server_ip, server_port: profile.port, orig_proxy_enabled: en, orig_proxy_server: srv, orig_proxy_bypass: byp }.save_atomic(dir);
}
fn rollback_start(dir: &Path, added: &[Ipv4Addr], sup: Option<&mut CoreSupervisor>, keep_journal: bool, err: String) -> Result<(u32, u32), String> {
    remove_split_default_routes(); remove_bypass_routes(added); if let Some(s) = sup { let _ = s.stop(); } if !keep_journal { let _ = NetStateJournal::remove(dir); } Err(err)
}
