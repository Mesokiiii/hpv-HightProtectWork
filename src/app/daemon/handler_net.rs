//! System proxy validation/journal updates and `routes.wal` hot-reload for `DaemonController`.

use std::net::SocketAddr;

use crate::app::daemon::controller::DaemonController;
use crate::ipc::commands::IpcResponse;
use crate::os::net::resilience::journal::{FLAG_ROUTES_MUTATED, FLAG_TUN_ACTIVE, FLAG_WFP_ARMED};
use crate::os::net::resilience::NetStateJournal;
use crate::routing::{RouteAction, RoutingEngine};
use crate::storage::{ProfileStore, RouteRuleStore};

impl DaemonController {
    pub(super) fn apply_system_proxy(&mut self, host_port: Option<String>) -> IpcResponse {
        match host_port {
            Some(addr) => {
                let sa = match validate_loopback_proxy(&addr) {
                    Ok(s) => s,
                    Err(msg) => return IpcResponse::Error { code: 400, message: msg },
                };
                if !self.dry_run {
                    if let Some(ref dir) = self.data_dir {
                        let extra = (if self.tun_gateway.is_active() { FLAG_TUN_ACTIVE | FLAG_ROUTES_MUTATED } else { 0 })
                            | (if self.ks.is_armed() { FLAG_WFP_ARMED } else { 0 });
                        if let Err(e) = self.write_proxy_journal_for(dir, &sa.ip().to_string(), sa.port(), extra) {
                            return IpcResponse::Error { code: 500, message: format!("journal write failed: {e}") };
                        }
                    }
                }
                match self.proxy_guard.enable_http_proxy(&addr, "") {
                    Ok(()) => {
                        self.system_proxy_addr = Some(addr.clone());
                        self.telemetry.set_proxy_active(true);
                        self.last_message = format!("System proxy set to {addr}");
                        IpcResponse::Ok { message: self.last_message.clone() }
                    }
                    Err(e) => {
                        if !self.dry_run && !self.tun_gateway.is_active() && !self.ks.is_armed() && !self.proxy_guard.is_active() {
                            if let Some(ref dir) = self.data_dir { let _ = NetStateJournal::remove(dir); }
                        }
                        IpcResponse::Error { code: 500, message: e.to_string() }
                    }
                }
            }
            None => match self.proxy_guard.restore_original() {
                Ok(()) => {
                    self.system_proxy_addr = None;
                    self.telemetry.set_proxy_active(false);
                    if !self.dry_run && !self.tun_gateway.is_active() && !self.ks.is_armed() {
                        if let Some(ref dir) = self.data_dir { let _ = NetStateJournal::remove(dir); }
                    }
                    self.last_message = "System proxy restored".to_string();
                    IpcResponse::Ok { message: self.last_message.clone() }
                }
                Err(e) => IpcResponse::Error { code: 500, message: e.to_string() },
            },
        }
    }

    pub(super) fn reload_routes(&mut self) -> IpcResponse {
        let mut fresh = RoutingEngine::new();
        fresh.add_domain_suffix("local", RouteAction::Direct);
        fresh.add_domain_suffix("lan", RouteAction::Direct);
        let lan_direct = self.data_dir.as_deref()
            .and_then(|d| ProfileStore::open(d.join("profiles.wal")).ok())
            .map_or_else(|| self.profiles.settings_v2_or_default().lan_direct, |s| s.settings_v2_or_default().lan_direct);
        fresh.set_bypass_lan(lan_direct);
        let mut count = 0usize;
        if let Some(ref dir) = self.data_dir {
            let rwal = dir.join("routes.wal");
            if rwal.exists() {
                match RouteRuleStore::open(&rwal) {
                    Ok(store) => { count = store.len(); store.apply_to_engine(&mut fresh); }
                    Err(e) => return IpcResponse::Error { code: 500, message: format!("failed to reload routes.wal: {e}") },
                }
            }
        }
        self.router.replace(fresh);
        self.last_message = format!("Routing tables reloaded ({count} rules)");
        IpcResponse::Ok { message: self.last_message.clone() }
    }
}

fn validate_loopback_proxy(host_port: &str) -> Result<SocketAddr, String> {
    let trimmed = host_port.trim();
    if trimmed.is_empty() || trimmed.contains(';') || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err("proxy address contains forbidden whitespace or delimiter".into());
    }
    let endpoint = match trimmed.split_once('=') {
        Some((s, rest)) if (s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https")) && !rest.contains('=') => rest,
        Some(_) => return Err("unsupported or malformed proxy scheme prefix".into()),
        None => trimmed,
    };
    let sa: SocketAddr = endpoint.parse().map_err(|_| "proxy host:port must be a loopback IP socket address".to_owned())?;
    if !sa.ip().is_loopback() || sa.port() == 0 {
        return Err("system proxy must bind to a loopback address with port 1..=65535".into());
    }
    Ok(sa)
}
