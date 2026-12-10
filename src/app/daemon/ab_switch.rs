//! A/B slot switching for Xray core over `LocalProxyRelay`.

use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::xray_launch::{
    alloc_slot_ports, cached_xray_sha3, find_allowlisted_xray, wait_for_xray_ready,
};
use crate::net::proxy::relay::{LocalProxyRelay, RelayStats};
use crate::protocol::ServerProfile;
use crate::storage::config_gen::{
    generate_xray_config_with_hints, CoreSupervisor, SupervisorConfig, XrayRuntimeHints,
};
use crate::storage::{AppSettings, RouteRule};

const DRAIN_DELAY: Duration = Duration::from_millis(2000);

/// Result of launching or hot-swapping an Xray A/B slot.
pub(super) enum SwitchOutcome {
    /// Existing `LocalProxyRelay` atomically swapped to the newly warmed standby slot.
    Seamless { pid: u32, slot: char, switch_ms: u128, generation: u64 },
    /// New `LocalProxyRelay` bound (first connect or local listen ports changed).
    ColdStart { pid: u32, slot: char, switch_ms: u128 },
}

/// Active supervised Xray slot bound to dedicated ephemeral loopback ports.
pub(super) struct AbSlot {
    slot_id: char,
    supervisor: CoreSupervisor,
    http_port: u16,
    socks_port: u16,
}

/// Coordinates A/B Xray sidecar slots behind a stable local loopback TCP relay.
pub(super) struct SwitchEngine {
    active_slot: Option<AbSlot>,
    relay: Option<LocalProxyRelay>,
    pending_drain: Option<JoinHandle<()>>,
    next_is_b: bool,
    cached_sha3: Option<(PathBuf, u64, u64, [u8; 64])>,
}

impl SwitchEngine {
    /// Creates an idle switch engine with no active slot or relay.
    #[inline]
    pub(super) const fn new() -> Self {
        Self { active_slot: None, relay: None, pending_drain: None, next_is_b: false, cached_sha3: None }
    }

    fn join_pending_drain(&mut self) {
        if let Some(h) = self.pending_drain.take() { let _ = h.join(); }
    }

    /// Locates an allowlisted `xray.exe` and returns its cached SHA3-512 digest.
    pub(super) fn resolve_xray_binary(&mut self, dir: &Path) -> Result<(PathBuf, Vec<PathBuf>, [u8; 64]), String> {
        let (exe, dirs) = find_allowlisted_xray(dir)
            .ok_or_else(|| "xray.exe не найден рядом с приложением".to_string())?;
        let sha3 = cached_xray_sha3(&exe, &mut self.cached_sha3)?;
        Ok((exe, dirs, sha3))
    }

    /// Starts a standby Xray slot and switches the relay to it.
    pub(super) fn switch_or_start(
        &mut self, dir: &Path, profile: &ServerProfile, settings: &AppSettings,
        rules: &[RouteRule], hints: &XrayRuntimeHints,
    ) -> Result<SwitchOutcome, String> {
        self.join_pending_drain();
        let started = Instant::now();
        let (slot, avoid) = match self.active_slot.as_ref() {
            Some(cur) => (
                if cur.slot_id == 'a' { 'b' } else { 'a' },
                [settings.http_port, settings.socks_port, cur.http_port, cur.socks_port],
            ),
            None => (
                if self.next_is_b { 'b' } else { 'a' },
                [settings.http_port, settings.socks_port, 0, 0],
            ),
        };
        let (slot_http, slot_socks) = alloc_slot_ports(&avoid)?;

        let mut slot_settings = settings.clone();
        slot_settings.http_port = slot_http;
        slot_settings.socks_port = slot_socks;
        let xray_json = generate_xray_config_with_hints(profile, &slot_settings, rules, hints)
            .map_err(|e| format!("xray config failed: {e}"))?;

        let (exe_path, allowed_dirs, expected_sha3_512) = self.resolve_xray_binary(dir)?;
        let config_path = dir.join(format!("active_xray_{slot}.json"));
        let sup_cfg = SupervisorConfig { exe_path, allowed_dirs, expected_sha3_512, config_path };

        let mut sup = CoreSupervisor::new();
        let pid = sup.start(&sup_cfg, &xray_json).map_err(|e| format!("xray launch failed: {e}"))?;
        if let Err(err) = wait_for_xray_ready(&mut sup, slot_http, slot_socks) {
            let _ = sup.stop();
            return Err(err);
        }

        let mut new_slot = AbSlot { slot_id: slot, supervisor: sup, http_port: slot_http, socks_port: slot_socks };
        if self.active_slot.is_some()
            && self.relay.as_ref().is_some_and(|r| r.matches_listen_ports(settings.http_port, settings.socks_port))
        {
            let generation = self.relay.as_ref().map_or(0, |r| r.swap_targets(slot_http, slot_socks));
            let old_slot = self.active_slot.replace(new_slot);
            self.next_is_b = slot == 'a';
            if let Some(mut old) = old_slot {
                self.pending_drain = std::thread::Builder::new()
                    .name("hpwd-slot-drain".into())
                    .stack_size(64 * 1024)
                    .spawn(move || { std::thread::sleep(DRAIN_DELAY); let _ = old.supervisor.stop(); })
                    .ok();
            }
            return Ok(SwitchOutcome::Seamless { pid, slot, switch_ms: started.elapsed().as_millis(), generation });
        }

        if let Some(mut old_relay) = self.relay.take() { old_relay.stop(); }
        if let Some(mut old_slot) = self.active_slot.take() { let _ = old_slot.supervisor.stop(); }

        let relay = match LocalProxyRelay::start(settings.http_port, settings.socks_port, slot_http, slot_socks) {
            Ok(r) => r,
            Err(e) => {
                let _ = new_slot.supervisor.stop();
                return Err(format!("local proxy relay failed ({}/{}): {e}", settings.http_port, settings.socks_port));
            }
        };
        self.relay = Some(relay);
        self.active_slot = Some(new_slot);
        self.next_is_b = slot == 'a';
        Ok(SwitchOutcome::ColdStart { pid, slot, switch_ms: started.elapsed().as_millis() })
    }

    /// Stops the local relay first, then terminates the active Xray slot cleanly.
    pub(super) fn stop_all(&mut self) {
        if let Some(mut relay) = self.relay.take() { relay.stop(); }
        if let Some(mut slot) = self.active_slot.take() { let _ = slot.supervisor.stop(); }
        self.join_pending_drain();
    }

    #[inline] pub(super) fn is_active(&self) -> bool { self.active_slot.is_some() }
    pub(super) fn is_core_running(&mut self) -> bool { self.active_slot.as_mut().is_some_and(|s| s.supervisor.is_running()) }
    #[inline] pub(super) fn relay_stats(&self) -> Option<RelayStats> { self.relay.as_ref().map(LocalProxyRelay::stats) }
}

impl Drop for SwitchEngine { fn drop(&mut self) { self.stop_all(); } }
