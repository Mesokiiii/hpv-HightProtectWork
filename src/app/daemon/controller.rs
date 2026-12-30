//! Daemon state machine wiring profiles, lazy routing, WFP kill-switch, and proxy guard.

use core::fmt;
use core::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use crate::app::daemon::{ab_switch::SwitchEngine, kill_switch::DaemonKillSwitch, stats::EngineTelemetry, tun_gateway::TunGateway};
use crate::app::ui::dashboard::{ConnectionPhase, DashboardState, PQ_CIPHER_SUITE};
use crate::ipc::commands::{CommandHandler, IpcCommand, IpcResponse};
use crate::os::net::proxy::{ProxyGuard, ProxySnapshot};
use crate::protocol::{parse_proxy_uri, ServerProfile};
use crate::routing::{RouteAction, RoutingEngine};
use crate::storage::ProfileStore;

const DEFAULT_INIT_MSG: &str = "Daemon initialized (PQ-Hybrid ready)";

/// Lazily initialized routing engine keeping idle `hpwd.exe` Private RAM & L1i minimal.
pub(super) struct LazyRouter(OnceLock<Box<RoutingEngine>>);

impl LazyRouter {
    #[inline] const fn new() -> Self { Self(OnceLock::new()) }
    pub(super) fn replace(&mut self, next: RoutingEngine) { self.0 = OnceLock::new(); let _ = self.0.set(Box::new(next)); }

    #[cold] #[inline(never)]
    fn init_default() -> Box<RoutingEngine> {
        let mut router = RoutingEngine::new();
        router.add_domain_suffix("local", RouteAction::Direct);
        router.add_domain_suffix("lan", RouteAction::Direct);
        Box::new(router)
    }
}

impl Deref for LazyRouter {
    type Target = RoutingEngine;
    #[inline] fn deref(&self) -> &RoutingEngine { self.0.get_or_init(Self::init_default) }
}
impl DerefMut for LazyRouter {
    #[inline] fn deref_mut(&mut self) -> &mut RoutingEngine {
        if self.0.get().is_none() { let _ = self.0.set(Self::init_default()); }
        match self.0.get_mut() { Some(r) => r, None => unreachable!() }
    }
}

/// Central daemon controller implementing authenticated IPC command handling.
pub struct DaemonController {
    pub(super) telemetry: Arc<EngineTelemetry>,
    pub(super) started_at: Instant,
    pub(super) data_dir: Option<PathBuf>,
    pub(super) switcher: SwitchEngine,
    pub(super) tun_gateway: TunGateway,
    pub(super) active_profile: Option<String>,
    pub(super) profiles: ProfileStore,
    pub(super) router: LazyRouter,
    pub(super) ks: DaemonKillSwitch,
    pub(super) proxy_guard: ProxyGuard,
    pub(super) system_proxy_addr: Option<String>,
    pub(super) last_message: String,
    pub(super) active_theme: String,
    pub(super) dry_run: bool,
    pub(super) tun_mode: bool,
    pub(super) shutdown_requested: bool,
}

impl DaemonController {
    /// Creates a controller backed by `ProfileStore` (zero eager router/message heap allocation).
    pub fn new_with_store(profiles: ProfileStore, dry_run: bool) -> Self {
        let ks = DaemonKillSwitch::new(profiles.settings().kill_switch, dry_run);
        let proxy_guard = if dry_run { ProxyGuard::new_dry_run(ProxySnapshot::direct()) } else { ProxyGuard::new() };
        Self {
            telemetry: Arc::new(EngineTelemetry::new()), started_at: Instant::now(),
            data_dir: None, switcher: SwitchEngine::new(), tun_gateway: TunGateway::new(),
            active_profile: None, profiles, router: LazyRouter::new(), ks, proxy_guard,
            system_proxy_addr: None, last_message: String::new(), active_theme: String::new(),
            dry_run, tun_mode: false, shutdown_requested: false,
        }
    }

    /// Opens `profiles.wal` inside `data_dir` and constructs a `DaemonController`.
    pub fn open(data_dir: &Path, dry_run: bool) -> Result<Self, String> {
        std::fs::create_dir_all(data_dir).map_err(|e| err_create_dir(data_dir, &e))?;
        let _ = crate::os::net::resilience::heal::heal_network_state(data_dir, false, dry_run);
        let store = ProfileStore::open(data_dir.join("profiles.wal"))
            .map_err(|e| fmt_err("failed to open ProfileStore", &e))?;
        let mut ctrl = Self::new_with_store(store, dry_run);
        ctrl.data_dir = Some(data_dir.to_path_buf());
        Ok(ctrl)
    }

    /// Imports a VPN share URI, persists it in the WAL `ProfileStore`, and returns it.
    pub fn import_uri(&mut self, uri: &str) -> Result<ServerProfile, String> {
        let profile = parse_proxy_uri(uri).map_err(|e| fmt_err("", &e))?;
        let id = self.profiles.upsert_profile(profile.clone()).map_err(|e| fmt_err("", &e))?;
        self.last_message = fmt_imported(&profile.name, &id);
        Ok(profile)
    }

    /// Toggles connection state for GUI/tray quick actions using the active or first profile.
    pub fn toggle_connect(&mut self) -> Result<String, String> {
        if self.telemetry.phase() == ConnectionPhase::Connected {
            let _ = self.handle(IpcCommand::Disconnect);
            return Ok(String::from("Disconnected"));
        }
        let target_id = self.active_profile.clone()
            .or_else(|| self.ks.last_profile().map(str::to_owned))
            .or_else(|| self.profiles.list_profiles().first().map(|p| p.id.clone()))
            .unwrap_or_else(|| String::from("default-pq"));
        let tun_mode = self.data_dir.as_deref()
            .and_then(|d| ProfileStore::open(d.join("profiles.wal")).ok())
            .map_or(self.profiles.settings().tun_mode, |s| s.settings().tun_mode);
        match self.handle(IpcCommand::Connect { profile_id: target_id.clone(), tun_mode }) {
            IpcResponse::Ok { message } => Ok(message),
            IpcResponse::Error { message, .. } => Err(message),
            _ => Ok(fmt_connected(&target_id)),
        }
    }

    /// Builds an immutable `DashboardState` snapshot for the Win32 GUI or CLI.
    pub fn dashboard_snapshot(&self) -> DashboardState {
        let snap = self.telemetry.snapshot();
        let last_message = if self.last_message.is_empty() { DEFAULT_INIT_MSG.to_owned() } else { self.last_message.clone() };
        DashboardState {
            phase: snap.phase,
            active_profile: self.active_profile.as_deref().unwrap_or("none").to_owned(),
            cipher_suite: PQ_CIPHER_SUITE, epoch: snap.epoch, rtt_ms: snap.rtt_ms,
            tx_bytes: snap.tx_bytes, rx_bytes: snap.rx_bytes,
            kill_switch_armed: self.ks.is_armed(),
            system_proxy_active: self.proxy_guard.is_active(),
            profile_count: self.profiles.counts().0, last_message,
        }
    }

    #[inline] pub fn is_shutdown_requested(&self) -> bool { self.shutdown_requested }
    #[inline] pub fn active_theme(&self) -> &str { if self.active_theme.is_empty() { "default" } else { &self.active_theme } }
    #[inline] pub fn data_dir(&self) -> Option<&Path> { self.data_dir.as_deref() }
    #[inline] pub fn router(&self) -> &RoutingEngine { &self.router }
    #[inline] pub fn profiles(&self) -> &ProfileStore { &self.profiles }
    #[inline] pub fn telemetry(&self) -> &Arc<EngineTelemetry> { &self.telemetry }
}

#[cold] #[inline(never)] fn err_create_dir(d: &Path, e: &dyn fmt::Display) -> String { format!("failed to create data dir {}: {e}", d.display()) }
#[cold] #[inline(never)] fn fmt_err(p: &str, e: &dyn fmt::Display) -> String { if p.is_empty() { e.to_string() } else { format!("{p}: {e}") } }
#[cold] #[inline(never)] fn fmt_imported(name: &str, id: &str) -> String { format!("Imported profile {name} ({id})") }
#[cold] #[inline(never)] fn fmt_connected(target_id: &str) -> String { format!("Connected: {target_id}") }
