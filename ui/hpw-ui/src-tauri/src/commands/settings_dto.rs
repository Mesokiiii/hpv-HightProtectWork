//! Full UI settings, routing rules, ping, and config export Serde DTOs (camelCase).

use serde::{Deserialize, Serialize};

#[path = "settings_v2_map.rs"]
mod settings_v2_map;

use crate::commands::ping_probe::validate_probe_url;

const DEFAULT_DNS: &str = "https://1.1.1.1/dns-query\nhttps://dns.google/dns-query";
const DEFAULT_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
const DEFAULT_UA: &str = "Happ/4.8.11";
pub const ALLOWED_LOG_LEVELS: &[&str] = &["none", "error", "warning", "info", "debug"];

const fn default_true() -> bool {
    true
}

/// Full desktop UI & core settings payload persisted in `ui_settings.json` + `profiles.wal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UiSettingsDto {
    pub mode: String,
    pub kill_switch: bool,
    pub connect_on_launch: bool,
    pub autostart: bool,
    pub tray_on_close: bool,
    pub auto_reconnect: bool,
    pub sub_themes: bool,
    pub language: String,
    pub auto_update: bool,
    pub expert: bool,
    #[serde(default = "default_true")]
    pub show_ru_bypass_toggle: bool,
    pub socks_port: u16,
    pub http_port: u16,
    pub allow_lan: bool,
    pub ipv6: bool,
    pub dns: String,
    pub dns_mode: String,
    pub mtu: u16,
    pub routing_preset: String,
    pub lan_direct: bool,
    pub provider_routing: bool,
    pub dpi: bool,
    pub frag_packets: String,
    pub frag_length: String,
    pub frag_interval: String,
    pub noise: bool,
    pub balancer: String,
    pub probe_url: String,
    pub probe_interval: u32,
    pub rekey: u64,
    pub mux: bool,
    pub mux_concurrency: u16,
    pub log_level: String,
    pub user_agent: String,
    pub theme: String,
    pub accent: String,
}

impl Default for UiSettingsDto {
    fn default() -> Self {
        Self {
            mode: "proxy".into(), kill_switch: false, connect_on_launch: false, autostart: false,
            tray_on_close: true, auto_reconnect: true, sub_themes: true, language: "ru".into(),
            auto_update: false, expert: false, show_ru_bypass_toggle: true,
            socks_port: 10808, http_port: 10809, allow_lan: false, ipv6: false,
            dns: DEFAULT_DNS.into(), dns_mode: "ipv4".into(), mtu: 1500,
            routing_preset: "ru-direct".into(), lan_direct: true, provider_routing: true,
            dpi: true, frag_packets: "tlshello".into(), frag_length: "100-200".into(),
            frag_interval: "10-20".into(), noise: false, balancer: "leastPing".into(),
            probe_url: DEFAULT_PROBE_URL.into(), probe_interval: 60, rekey: 65_536,
            mux: false, mux_concurrency: 8, log_level: "warning".into(),
            user_agent: DEFAULT_UA.into(), theme: "system".into(), accent: "goldapple".into(),
        }
    }
}

impl UiSettingsDto {
    /// Normalizes supported language tags (`"zh"`/`"zh-cn"` -> `"zh-CN"`, `"ru"`, `"en"`).
    pub fn normalize_language(&mut self) -> Result<(), String> {
        let low = self.language.trim().to_ascii_lowercase();
        let canonical = match low.as_str() {
            "ru" => "ru",
            "en" => "en",
            "zh" | "zh-cn" => "zh-CN",
            _ => return Err("language must be 'ru', 'en', or 'zh-CN'".into()),
        };
        self.language = canonical.to_owned();
        Ok(())
    }

    /// Validates ports, MTU, PQ rekey, probe URL/interval, language, mux, log level, UA, and V2.
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.mode.as_str(), "proxy" | "tun") {
            return Err("mode must be 'proxy' or 'tun'".into());
        }
        let low_lang = self.language.trim().to_ascii_lowercase();
        if !matches!(low_lang.as_str(), "ru" | "en" | "zh" | "zh-cn") {
            return Err("language must be 'ru', 'en', or 'zh-CN'".into());
        }
        if self.socks_port == 0 || self.http_port == 0 {
            return Err("SOCKS5 and HTTP ports must be in 1..=65535".into());
        }
        if self.socks_port == self.http_port {
            return Err("SOCKS5 and HTTP ports must differ".into());
        }
        if !(1280..=9000).contains(&self.mtu) {
            return Err("MTU must be in 1280..=9000".into());
        }
        if !(1024..=1_048_576).contains(&self.rekey) {
            return Err("PQ rekey packet threshold must be in 1024..=1048576".into());
        }
        validate_probe_url(&self.probe_url)?;
        if !(10..=3600).contains(&self.probe_interval) {
            return Err("probeInterval must be in 10..=3600 seconds".into());
        }
        if !(1..=128).contains(&self.mux_concurrency) {
            return Err("muxConcurrency must be in 1..=128".into());
        }
        if !ALLOWED_LOG_LEVELS.contains(&self.log_level.as_str()) {
            return Err("logLevel must be one of none|error|warning|info|debug".into());
        }
        if self.user_agent.len() > 256 || self.user_agent.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err("userAgent must be <= 256 bytes without control chars".into());
        }
        self.to_app_settings_v2().validate().map_err(|e| e.to_string())
    }
}

/// Custom split-tunneling rule DTO (`kind`: domain|ip|app, `action`: vpn|direct|block).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteRuleDto {
    #[serde(alias = "match")]
    pub match_expr: String,
    pub kind: String,
    pub action: String,
}

/// Parallel latency probe result for a single profile endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingResultDto { pub id: String, pub rtt_ms: Option<u32> }

/// Sanitized Xray JSON configuration export payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportConfigDto { pub profile_name: String, pub json: String }
