//! Strictly redacted Serde JSON DTOs for dashboard, profiles, actions, and net-heal.
//!
//! Zero raw VPN secrets (UUIDs, passwords, Reality keys, session tokens) ever cross IPC to JS.

use new_hpw::ipc::commands::{RedactedProfile, StatsSnapshot};
use new_hpw::os::net::resilience::heal::HealReport;
use new_hpw::protocol::ServerProfile;
use serde::{Deserialize, Serialize};

pub use crate::deep_link_dto::PendingImportDto;
pub use super::dto_sub::SubscriptionDto;
pub use super::dto_theme_upd::{PqUpdatePayload, ThemeAssetInput, ThemeItem, ThemeSwitchResult};
pub use super::settings_dto::{ExportConfigDto, PingResultDto, RouteRuleDto, UiSettingsDto};

/// Runtime traffic telemetry snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsPayload {
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub active_connections: u32,
    pub uptime_secs: u64,
}

impl From<StatsSnapshot> for StatsPayload {
    fn from(s: StatsSnapshot) -> Self {
        Self {
            bytes_tx: s.bytes_tx, bytes_rx: s.bytes_rx,
            active_connections: s.active_connections, uptime_secs: s.uptime_secs,
        }
    }
}

/// Strictly redacted VPN profile metadata safe for WebView rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    pub id: String,
    pub name: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub security: String,
    pub network: String,
    #[serde(default)] pub balancers_count: u16,
    #[serde(default)] pub balancer_types: String,
    #[serde(default)] pub outbounds_count: u16,
    #[serde(default)] pub sub_tag: String,
}

/// Alias matching camelCase DTO naming across Tauri commands.
pub type ProfileDto = ProfileSummary;

impl ProfileSummary {
    /// Builds a redacted summary from a daemon IPC `RedactedProfile`.
    pub fn from_redacted(p: RedactedProfile) -> Self {
        Self {
            id: p.id, name: p.name, scheme: p.kind, host: p.host, port: p.port,
            security: p.security, network: "tcp".to_owned(),
            balancers_count: p.balancers_count, balancer_types: p.balancer_types,
            outbounds_count: p.outbounds_count, sub_tag: p.sub_tag,
        }
    }

    /// Builds a redacted summary from a local `ServerProfile` (stripping all secrets).
    pub fn from_server_profile(p: &ServerProfile) -> Self {
        let extra_u16 = |k: &str| p.get_extra(k).and_then(|v| v.parse::<u16>().ok()).unwrap_or(0);
        let network = if p.network.is_empty() { "tcp" } else { &p.network };
        Self {
            id: p.id.clone(), name: p.name.clone(), scheme: p.kind.as_str().to_owned(),
            host: p.host.clone(), port: p.port, security: p.security.clone(),
            network: network.to_owned(),
            balancers_count: extra_u16("balancers_count"),
            balancer_types: p.get_extra("balancer_types").unwrap_or_default().to_owned(),
            outbounds_count: extra_u16("outbounds_count"),
            sub_tag: p.get_extra("sub_tag").unwrap_or_default().to_owned(),
        }
    }
}

/// Complete dashboard hydration snapshot returned by `get_dashboard_state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardPayload {
    pub daemon_online: bool,
    pub connected: bool,
    pub active_profile: Option<String>,
    pub tun_mode: bool,
    pub kill_switch: bool,
    #[serde(default)]
    pub kill_switch_desired: bool,
    #[serde(default)]
    pub kill_switch_lockdown: bool,
    #[serde(default)]
    pub kill_switch_state: String,
    pub system_proxy: Option<String>,
    pub cipher_suite: String,
    pub stats: StatsPayload,
    pub profiles: Vec<ProfileSummary>,
    pub active_theme: String,
    pub active_theme_url: String,
    pub themes: Vec<ThemeItem>,
    pub pq_update: PqUpdatePayload,
    pub pending_import: Option<PendingImportDto>,
    pub last_message: String,
}

/// Standard command acknowledgement returned by connect/disconnect/toggle commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionResult {
    pub ok: bool,
    pub message: String,
}

/// Alias matching DTO naming for subscription/action commands.
pub type ActionResultDto = ActionResult;

/// Structured OS network recovery report returned by `run_net_heal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetHealPayload {
    pub journal_found: bool,
    pub orphan_pid: Option<u32>,
    pub proxy_restored: bool,
    pub firewall_cleaned: bool,
    pub routes_cleaned: bool,
    pub dns_flushed: bool,
    pub journal_cleared: bool,
    pub dry_run: bool,
    pub actions: Vec<String>,
    pub summary: String,
}

impl From<HealReport> for NetHealPayload {
    fn from(r: HealReport) -> Self {
        let summary = r.format_summary();
        Self {
            journal_found: r.journal_found, orphan_pid: r.orphan_pid,
            proxy_restored: r.proxy_restored, firewall_cleaned: r.firewall_cleaned,
            routes_cleaned: r.routes_cleaned, dns_flushed: r.dns_flushed,
            journal_cleared: r.journal_cleared, dry_run: r.dry_run,
            actions: r.actions, summary,
        }
    }
}
