//! Ephemeral Tauri v2 host for `new_hpw`.
//!
//! Security & RAM guarantees:
//! - Pre-GTK NVIDIA + Wayland DMABUF guard runs BEFORE `tauri::Builder`.
//! - `tauri-plugin-single-instance` is registered FIRST (before `deep-link`).
//! - Zero privileged shell/fs/http/process/tray/updater Tauri plugins.
//! - Custom `hpw-theme://` protocol routes exclusively through `ThemeStore`.
//! - `WindowEvent::CloseRequested` exits immediately (`0 B` closed WebView RAM).
//! - External WebView navigations are blocked by `nav_guard`.

pub mod commands;
pub mod daemon_spawn;
pub mod deep_link;
pub mod deep_link_dto;
pub mod ipc_client;
pub mod linux_gpu;
pub mod nav_guard;
pub mod pending_queue;
pub mod state;
pub mod theme_proto;
pub mod tray_spawn;
pub mod win_sys;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use tauri::{Manager, WindowEvent};
use tauri_plugin_deep_link::DeepLinkExt;

use crate::state::AppBackendState;

/// Entrypoint invoked by desktop `main.rs` and mobile library loaders.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    linux_gpu::apply_wayland_nvidia_guard();

    let (ipc_cfg, startup_uri) = ipc_client::parse_launch_config(std::env::args().skip(1));
    let backend_state = AppBackendState::new(ipc_cfg);

    let mut builder = tauri::Builder::default();

    #[cfg(desktop)]
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            deep_link::handle_single_instance_args(app, &argv);
        }));
    }

    builder
        .plugin(tauri_plugin_deep_link::init())
        .plugin(nav_guard::init())
        .manage(backend_state)
        .register_uri_scheme_protocol(theme_proto::THEME_SCHEME, |ctx, req| {
            let state = ctx.app_handle().state::<AppBackendState>();
            theme_proto::handle_theme_request(&state.theme_store, req)
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { .. } = event {
                let state = window.app_handle().state::<AppBackendState>();
                tray_spawn::ensure_tray_on_close(&state);
                window.app_handle().exit(0);
            }
        })
        .setup(move |app| {
            let mut seen_startup = HashSet::new();
            if let Some(uri) = startup_uri {
                if seen_startup.insert(uri.clone()) {
                    let _ = deep_link::enqueue_and_emit(app.handle(), &uri);
                }
            }
            if let Ok(Some(urls)) = app.deep_link().get_current() {
                for url in urls {
                    let raw = url.as_str().to_owned();
                    if seen_startup.insert(raw.clone()) {
                        let _ = deep_link::enqueue_and_emit(app.handle(), &raw);
                    }
                }
            }
            let handle = app.handle().clone();
            app.deep_link().on_open_url(move |event| {
                for url in event.urls() {
                    let _ = deep_link::enqueue_and_emit(&handle, url.as_str());
                }
                if let Some(win) = handle.get_webview_window("main") {
                    let _ = win.unminimize();
                    let _ = win.show();
                    let _ = win.set_focus();
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::dashboard::ui_ready,
            commands::dashboard::exit_ephemeral,
            commands::dashboard::get_dashboard_state,
            commands::vpn::connect_profile,
            commands::vpn::disconnect_vpn,
            commands::vpn::elevate_daemon_for_tun,
            commands::vpn::set_kill_switch,
            commands::vpn::set_system_proxy,
            commands::vpn::run_net_heal,
            commands::profiles::preview_import_uri,
            commands::profiles::confirm_import_uri,
            commands::profiles::delete_profile,
            commands::profiles::take_pending_import,
            commands::subscriptions::list_subscriptions,
            commands::subscriptions::import_subscription,
            commands::subscriptions::delete_subscription,
            commands::subscriptions::refresh_subscription,
            commands::settings::get_settings,
            commands::settings::save_settings,
            commands::settings::reset_settings,
            commands::settings::list_route_rules,
            commands::settings::save_route_rules,
            commands::tools::ping_servers,
            commands::tools::export_profile_config,
            commands::tools::run_resilience_check,
            commands::tools::open_external_url,
            commands::tools::open_logs_dir,
            commands::tools::read_recent_logs,
            commands::tools::build_diagnostic_report,
            commands::tools::clear_all_data,
            commands::themes::set_active_theme,
            commands::themes::install_theme_bundle,
            commands::themes::delete_theme,
            commands::updates::check_pq_update,
            commands::updates::verify_pq_manifest_offline,
            commands::updates::apply_pq_update,
        ])
        .run(tauri::generate_context!())
        .expect("error while running new_hpw Tauri v2 application");
}
