//! Bidirectional mapping between [`UiSettingsDto`] and WAL [`AppSettings`] / [`AppSettingsV2`].

use new_hpw::storage::store::settings_v2::AppSettingsV2;
use new_hpw::storage::AppSettings;

use super::UiSettingsDto;

impl UiSettingsDto {
    /// Projects V1 core-relevant fields into WAL-backed [`AppSettings`].
    pub fn to_app_settings(&self) -> AppSettings {
        AppSettings {
            tun_mode: self.mode == "tun",
            kill_switch: self.kill_switch,
            dpi_bypass: self.dpi,
            socks_port: self.socks_port,
            http_port: self.http_port,
            pq_rekey_packets: self.rekey,
            custom_sub_ua: self.user_agent.clone(),
            auto_update_core: self.auto_update,
        }
    }

    /// Overlays live V1 WAL [`AppSettings`] onto this UI settings snapshot.
    pub fn overlay_app_settings(&mut self, s: &AppSettings) {
        self.mode = if s.tun_mode { "tun" } else { "proxy" }.into();
        self.kill_switch = s.kill_switch;
        self.dpi = s.dpi_bypass;
        self.socks_port = s.socks_port;
        self.http_port = s.http_port;
        self.rekey = s.pq_rekey_packets;
        if !s.custom_sub_ua.is_empty() {
            self.user_agent = s.custom_sub_ua.clone();
        }
        self.auto_update = s.auto_update_core;
    }

    /// Projects extended routing, DNS, MTU, DPI, mux, and logging fields into [`AppSettingsV2`].
    pub fn to_app_settings_v2(&self) -> AppSettingsV2 {
        AppSettingsV2 {
            routing_preset: self.routing_preset.clone(),
            lan_direct: self.lan_direct,
            provider_routing: self.provider_routing,
            ipv6: self.ipv6,
            dns_servers: self.dns.clone(),
            dns_mode: self.dns_mode.clone(),
            mtu: self.mtu,
            allow_lan: self.allow_lan,
            log_level: self.log_level.clone(),
            dpi_frag_packets: self.frag_packets.clone(),
            dpi_frag_length: self.frag_length.clone(),
            dpi_frag_interval: self.frag_interval.clone(),
            dpi_noise: self.noise,
            mux: self.mux,
            mux_concurrency: self.mux_concurrency,
            custom_sub_ua: self.user_agent.clone(),
            v2_persisted: true,
        }
    }

    /// Merges persisted [`AppSettingsV2`] fields from `profiles.wal` onto this UI settings DTO.
    pub fn merge_from_store_v2(&mut self, v2: &AppSettingsV2) {
        self.routing_preset = v2.routing_preset.clone();
        self.lan_direct = v2.lan_direct;
        self.provider_routing = v2.provider_routing;
        self.ipv6 = v2.ipv6;
        self.dns = v2.dns_servers.clone();
        self.dns_mode = v2.dns_mode.clone();
        self.mtu = v2.mtu;
        self.allow_lan = v2.allow_lan;
        self.log_level = v2.log_level.clone();
        self.frag_packets = v2.dpi_frag_packets.clone();
        self.frag_length = v2.dpi_frag_length.clone();
        self.frag_interval = v2.dpi_frag_interval.clone();
        self.noise = v2.dpi_noise;
        self.mux = v2.mux;
        self.mux_concurrency = v2.mux_concurrency;
        if !v2.custom_sub_ua.is_empty() {
            self.user_agent = v2.custom_sub_ua.clone();
        }
    }
}
