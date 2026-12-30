//! Persistent Xray 26.11.9 TUN-to-SOCKS5 gateway lifecycle manager across seamless A/B switches.

#[path = "tun_journal.rs"]
mod tun_journal;

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::secret_redact::{redact_sensitive_text, redact_uris};
use crate::os::net::resilience::dns_flush::flush_os_dns_cache;
use crate::os::net::resilience::NetStateJournal;
#[cfg(not(windows))]
use crate::os::net::tun_os::remove_split_default_routes;
use crate::os::net::tun_os::{
    has_wintun_dll, is_process_elevated, remove_bypass_routes,
    wait_for_tun_interface_luid, DEFAULT_TUN_NAME,
};
use crate::protocol::ServerProfile;
use crate::storage::config_gen::xray_tun::generate_native_tun_gateway_config;
use crate::storage::config_gen::{CoreSupervisor, SupervisorConfig};
use tun_journal::{
    add_bypass_routes_tracked, configure_os_tun_if_needed, ipv4_only, query_uplink,
    resolve_required_bypass_ips, rollback_start, write_tun_journal,
};

/// Persistent native Xray 26.11.9 TUN gateway + LUID/uplink metadata + owned bypass routes.
pub(super) struct TunGateway {
    supervisor: Option<CoreSupervisor>,
    active: bool,
    if_index: u32,
    if_luid: u64,
    uplink_gw: [u8; 4],
    uplink_if: u32,
    uplink_alias: Option<String>,
    relay_socks_port: u16,
    bypass_ips: Vec<IpAddr>,
    owned_bypass_v4: Vec<Ipv4Addr>,
}

impl TunGateway {
    #[inline]
    pub(super) const fn new() -> Self {
        Self {
            supervisor: None, active: false, if_index: 0, if_luid: 0, uplink_gw: [0; 4],
            uplink_if: 0, uplink_alias: None, relay_socks_port: 0,
            bypass_ips: Vec::new(), owned_bypass_v4: Vec::new(),
        }
    }
    #[inline] pub(super) fn is_active(&self) -> bool { self.active }
    #[allow(dead_code)] #[inline] pub(super) fn tun_luid(&self) -> u64 { self.if_luid }
    #[allow(dead_code)] #[inline] pub(super) fn bypass_ips(&self) -> &[IpAddr] { &self.bypass_ips }
    #[allow(dead_code)] #[inline] pub(super) fn uplink_alias(&self) -> Option<&str> { self.uplink_alias.as_deref() }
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
        profile: &ServerProfile, relay_socks_port: u16, mtu: u16, log_level: &str, prev_proxy_active: bool,
    ) -> Result<(u32, u32), String> {
        if self.active && self.relay_socks_port == relay_socks_port && self.is_running() {
            if let Some(pid) = self.supervisor.as_ref().and_then(CoreSupervisor::pid) {
                return Ok((pid, self.if_index));
            }
        }
        if self.active || self.supervisor.is_some() { self.stop(None); }
        Self::check_prerequisites(xray_exe)?;
        let (uplink_gw, uplink_if, uplink_alias) = query_uplink()?;
        let ips = resolve_required_bypass_ips(profile)?;
        let ips_v4 = ipv4_only(&ips);
        write_tun_journal(dir, profile, &ips, prev_proxy_active);
        let added_v4 = add_bypass_routes_tracked(&ips_v4, uplink_gw, uplink_if).map_err(|e| {
            if !prev_proxy_active { let _ = NetStateJournal::remove(dir); }
            format!("TUN bypass routes failed: {e}")
        })?;
        let eff_mtu = if (576..=9000).contains(&mtu) { mtu } else { 1500 };
        let lvl = if log_level.trim().is_empty() { "warning" } else { log_level.trim() };
        let tun_json = match generate_native_tun_gateway_config(DEFAULT_TUN_NAME, eff_mtu, relay_socks_port, lvl, false) {
            Ok(j) => j, Err(e) => return rollback_start(dir, &added_v4, None, prev_proxy_active, format!("TUN config: {e}")),
        };
        let cfg = SupervisorConfig { exe_path: xray_exe.to_path_buf(), allowed_dirs: allowed_dirs.to_vec(), expected_sha3_512: sha3, config_path: dir.join("active_xray_tun.json") };
        let mut sup = CoreSupervisor::new();
        let pid = match sup.start(&cfg, &tun_json) {
            Ok(p) => p, Err(e) => return rollback_start(dir, &added_v4, None, prev_proxy_active, format!("TUN xray launch: {e}")),
        };
        let (if_index, if_luid) = match wait_for_tun_interface_luid(DEFAULT_TUN_NAME, Duration::from_secs(5)) {
            Ok(pair) if sup.is_running() => pair,
            res => {
                let reason = match res { Ok(_) => "xray exited after adapter creation".into(), Err(e) => format!("({}): {e}", if sup.is_running() { "running" } else { "exited" }) };
                let tail = redact_sensitive_text(&redact_uris(&sup.read_log_tail(320).unwrap_or_default()), &[]);
                let msg = if tail.is_empty() { format!("TUN adapter {reason}") } else { format!("TUN adapter {reason}; log: {tail}") };
                return rollback_start(dir, &added_v4, Some(&mut sup), prev_proxy_active, msg);
            }
        };
        if let Err(e) = configure_os_tun_if_needed(if_index, eff_mtu) { return rollback_start(dir, &added_v4, Some(&mut sup), prev_proxy_active, e); }
        let _ = flush_os_dns_cache(false);
        (self.supervisor, self.active, self.if_index, self.if_luid, self.uplink_gw, self.uplink_if, self.uplink_alias, self.relay_socks_port, self.bypass_ips, self.owned_bypass_v4) =
            (Some(sup), true, if_index, if_luid, uplink_gw, uplink_if, uplink_alias, relay_socks_port, ips, added_v4);
        Ok((pid, if_index))
    }
    pub(super) fn prepare_bypass_for_switch(&mut self, profile: &ServerProfile) -> Result<(Vec<IpAddr>, Vec<IpAddr>), String> {
        let target = resolve_required_bypass_ips(profile)?;
        let new_ips: Vec<IpAddr> = target.iter().copied().filter(|ip| !self.bypass_ips.contains(ip)).collect();
        let added = add_bypass_routes_tracked(&ipv4_only(&new_ips), self.uplink_gw, self.uplink_if)
            .map_err(|e| format!("TUN switch bypass failed: {e}"))?;
        self.owned_bypass_v4.extend_from_slice(&added);
        self.bypass_ips.extend_from_slice(&new_ips);
        Ok((target, new_ips))
    }
    pub(super) fn commit_bypass_after_switch(&mut self, dir: &Path, profile: &ServerProfile, keep_ips: &[IpAddr], prev_proxy_active: bool) {
        let stale_v4: Vec<Ipv4Addr> = self.owned_bypass_v4.iter().copied().filter(|ip| !keep_ips.contains(&IpAddr::V4(*ip))).collect();
        if !stale_v4.is_empty() { remove_bypass_routes(&stale_v4); }
        self.owned_bypass_v4.retain(|ip| keep_ips.contains(&IpAddr::V4(*ip)));
        self.bypass_ips.retain(|ip| keep_ips.contains(ip));
        write_tun_journal(dir, profile, &self.bypass_ips, prev_proxy_active);
    }
    pub(super) fn refresh_journal(&self, dir: &Path, profile: &ServerProfile, prev_proxy_active: bool) {
        write_tun_journal(dir, profile, &self.bypass_ips, prev_proxy_active);
    }
    pub(super) fn rollback_bypass_after_failed_switch(&mut self, added_new_ips: &[IpAddr]) {
        let rm_v4: Vec<Ipv4Addr> = self.owned_bypass_v4.iter().copied().filter(|ip| added_new_ips.contains(&IpAddr::V4(*ip))).collect();
        if !rm_v4.is_empty() { remove_bypass_routes(&rm_v4); }
        self.owned_bypass_v4.retain(|ip| !added_new_ips.contains(&IpAddr::V4(*ip)));
        self.bypass_ips.retain(|ip| !added_new_ips.contains(ip));
    }
    pub(super) fn stop(&mut self, dir: Option<&Path>) {
        if !self.active && self.bypass_ips.is_empty() && self.owned_bypass_v4.is_empty() && self.supervisor.is_none() { return; }
        #[cfg(not(windows))] remove_split_default_routes();
        if let Some(mut sup) = self.supervisor.take() { let _ = sup.stop(); }
        if !self.owned_bypass_v4.is_empty() { remove_bypass_routes(&self.owned_bypass_v4); }
        self.owned_bypass_v4.clear();
        self.bypass_ips.clear();
        let _ = flush_os_dns_cache(false);
        (self.active, self.if_index, self.if_luid, self.uplink_alias, self.relay_socks_port) = (false, 0, 0, None, 0);
        if let Some(d) = dir { let _ = NetStateJournal::remove(d); }
    }
}
impl Drop for TunGateway { fn drop(&mut self) { self.stop(None); } }
