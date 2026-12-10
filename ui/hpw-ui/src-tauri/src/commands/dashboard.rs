//! Window lifecycle (`ui_ready`, `exit_ephemeral`) and dashboard hydration commands.

use std::collections::HashMap;

use new_hpw::app::ui::dashboard::PQ_CIPHER_SUITE;
use new_hpw::ipc::commands::{IpcCommand, IpcResponse};
use new_hpw::storage::ProfileStore;
use tauri::{AppHandle, State, WebviewWindow};

use crate::commands::dto::{DashboardPayload, ProfileSummary, StatsPayload};
use crate::state::AppBackendState;
use crate::theme_proto::stylesheet_url_for_theme;

/// Reveals the dark `#0E121A` window once DOM + active theme CSS mount (zero white flash).
#[tauri::command]
pub fn ui_ready(window: WebviewWindow) -> Result<(), String> {
    window.show().map_err(|e| format!("Не удалось показать окно: {e}"))?;
    let _ = window.set_focus();
    Ok(())
}

/// Terminates the ephemeral UI process (0 B WebView RAM), placing HPW in the system tray if enabled.
#[tauri::command]
pub fn exit_ephemeral(app: AppHandle, state: State<'_, AppBackendState>) {
    crate::tray_spawn::ensure_tray_on_close(&state);
    app.exit(0);
}

/// Hydrates dashboard telemetry, profiles, themes, PQ update status, and pending imports.
#[tauri::command]
pub fn get_dashboard_state(state: State<'_, AppBackendState>) -> Result<DashboardPayload, String> {
    let active_theme = state.theme_store.active_theme();
    let active_theme_url = stylesheet_url_for_theme(&active_theme);
    let themes = state.list_theme_items();
    let pending_import = state.peek_pending_import();
    let mut pq_update = state.last_update();

    let batch = [
        IpcCommand::Status,
        IpcCommand::GetStats,
        IpcCommand::ListProfiles,
        IpcCommand::UpdateStatus,
    ];

    let Ok(resps) = state.ipc.send_batch(&batch) else {
        let ks_desired = ProfileStore::open(state.data_dir.join("profiles.wal"))
            .map(|s| s.settings().kill_switch)
            .unwrap_or(false);
        return Ok(DashboardPayload {
            daemon_online: false,
            connected: false,
            active_profile: None,
            tun_mode: false,
            kill_switch: false,
            kill_switch_desired: ks_desired,
            kill_switch_lockdown: false,
            kill_switch_state: derive_kill_switch_state(false, ks_desired, false),
            system_proxy: None,
            cipher_suite: PQ_CIPHER_SUITE.to_owned(),
            stats: StatsPayload::default(),
            profiles: state.read_local_profiles(),
            active_theme,
            active_theme_url,
            themes,
            pq_update,
            pending_import,
            last_message: "Локальный режим (служба не запущена)".to_owned(),
        });
    };

    let (mut connected, mut active_profile, mut tun_mode) = (false, None, false);
    let (mut kill_switch, mut kill_switch_desired, mut kill_switch_lockdown) = (false, false, false);
    let mut system_proxy = None;
    let mut stats = StatsPayload::default();
    let mut profiles = Vec::new();

    for resp in resps {
        match resp {
            IpcResponse::Status {
                connected: c, active_profile: ap, tun_mode: tm,
                kill_switch: ks, kill_switch_desired: ksd, kill_switch_lockdown: ksl,
                system_proxy: sp,
            } => {
                connected = c;
                active_profile = ap;
                tun_mode = tm;
                kill_switch = ks;
                kill_switch_desired = ksd;
                kill_switch_lockdown = ksl;
                system_proxy = sp;
            }
            IpcResponse::Stats(s) => stats = StatsPayload::from(s),
            IpcResponse::Profiles(list) => {
                let mut mapped: Vec<ProfileSummary> =
                    list.into_iter().map(ProfileSummary::from_redacted).collect();
                overlay_local_networks(&state, &mut mapped);
                profiles = mapped;
            }
            IpcResponse::UpdateInfo {
                current_version, available_version, pq_verified, stage, detail,
            } if !pq_update.verified => {
                pq_update.current_version = current_version;
                pq_update.latest_version = available_version;
                pq_update.update_available = stage == "available" || stage == "staged_verified";
                pq_update.verified = pq_verified;
                pq_update.ed25519_ok = pq_verified;
                pq_update.pq_sig_ok = pq_verified;
                pq_update.status_message = detail;
            }
            _ => {}
        }
    }

    let kill_switch_state = derive_kill_switch_state(kill_switch, kill_switch_desired, kill_switch_lockdown);
    Ok(DashboardPayload {
        daemon_online: true, connected, active_profile, tun_mode,
        kill_switch, kill_switch_desired, kill_switch_lockdown, kill_switch_state,
        system_proxy, cipher_suite: PQ_CIPHER_SUITE.to_owned(), stats, profiles,
        active_theme, active_theme_url, themes, pq_update, pending_import,
        last_message: "Служба подключения активна".to_owned(),
    })
}

fn derive_kill_switch_state(armed: bool, desired: bool, lockdown: bool) -> String {
    if lockdown {
        "lockdown"
    } else if armed {
        "armed"
    } else if desired {
        "standby"
    } else {
        "off"
    }
    .to_owned()
}

fn overlay_local_networks(state: &AppBackendState, profiles: &mut [ProfileSummary]) {
    if profiles.is_empty() { return; }
    let local_nets: HashMap<String, String> = state
        .read_local_profiles()
        .into_iter()
        .filter(|p| !p.network.is_empty())
        .map(|p| (p.id, p.network))
        .collect();
    for p in profiles.iter_mut() {
        if let Some(net) = local_nets.get(&p.id) { p.network = net.clone(); }
    }
}
