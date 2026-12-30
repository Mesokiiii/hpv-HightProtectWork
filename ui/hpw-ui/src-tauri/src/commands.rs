//! Typed `#[tauri::command]` surface and JSON DTOs for the ephemeral frontend.

pub mod dashboard;
pub mod dto;
pub mod dto_sub;
pub mod dto_theme_upd;
pub mod ping_probe;
pub mod profiles;
pub mod settings;
pub mod settings_dto;
pub mod subscriptions;
pub mod themes;
pub mod tools;
pub mod updates;
pub mod vpn;

pub use dashboard::{exit_ephemeral, get_dashboard_state, ui_ready};
pub use dto::{
    ActionResult, ActionResultDto, DashboardPayload, ExportConfigDto, NetHealPayload,
    PendingImportDto, PingResultDto, PqUpdatePayload, ProfileDto, ProfileSummary, RouteRuleDto,
    StatsPayload, SubscriptionDto, ThemeAssetInput, ThemeItem, ThemeSwitchResult, UiSettingsDto,
};
pub use profiles::{confirm_import_uri, delete_profile, preview_import_uri, take_pending_import};
pub use settings::{
    get_settings, list_route_rules, reset_settings, save_route_rules, save_settings,
};
pub use subscriptions::{
    delete_subscription, import_subscription, list_subscriptions, refresh_subscription,
};
pub use themes::{delete_theme, install_theme_bundle, set_active_theme};
pub use tools::{
    build_diagnostic_report, clear_all_data, export_profile_config, open_external_url,
    open_logs_dir, ping_servers, read_recent_logs, run_resilience_check, validate_external_url,
};
pub use updates::{check_pq_update, verify_pq_manifest_offline};
pub use vpn::{
    connect_profile, disconnect_vpn, elevate_daemon_for_tun, run_net_heal, set_kill_switch,
    set_system_proxy,
};
