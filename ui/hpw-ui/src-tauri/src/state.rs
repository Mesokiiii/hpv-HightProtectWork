//! Shared managed Tauri application state (`AppBackendState`).

use std::path::PathBuf;
use std::sync::Mutex;

use new_hpw::app::daemon::service::default_data_dir;
use new_hpw::app::theme::{ThemeStore, BUILTIN_THEMES};
use new_hpw::storage::ProfileStore;
use new_hpw::updater::pipeline::current_app_semver;

use crate::commands::dto::{PqUpdatePayload, ProfileSummary, ThemeItem};
use crate::commands::ping_probe::cleanup_stale_probe_configs;
use crate::deep_link::{PendingImport, PendingImportDto};
use crate::ipc_client::{DaemonClient, IpcEndpointConfig};
use crate::pending_queue::PendingImportVault;
use crate::theme_proto::stylesheet_url_for_theme;

/// Thread-safe backend state managed by Tauri across commands and protocol handlers.
pub struct AppBackendState {
    pub ipc: DaemonClient,
    pub data_dir: PathBuf,
    pub theme_store: ThemeStore,
    pending_imports: PendingImportVault,
    last_update: Mutex<PqUpdatePayload>,
}

impl AppBackendState {
    /// Initializes backend state using `ipc_cfg` and default user-scoped `data_dir`.
    pub fn new(ipc_cfg: IpcEndpointConfig) -> Self {
        let data_dir = default_data_dir();
        let _ = cleanup_stale_probe_configs(&data_dir);
        let theme_store = ThemeStore::open(&data_dir);
        let initial_upd = PqUpdatePayload::idle(&current_app_semver().to_string());
        Self {
            ipc: DaemonClient::new(ipc_cfg, data_dir.clone()),
            data_dir,
            theme_store,
            pending_imports: PendingImportVault::default(),
            last_update: Mutex::new(initial_upd),
        }
    }

    pub fn store_pending_import(&self, pending: PendingImport, notify: bool) -> PendingImportDto {
        self.pending_imports.insert(pending, notify)
    }

    pub fn queue_pending_import(&self, pending: PendingImport) -> PendingImportDto {
        self.pending_imports.insert(pending, true)
    }

    pub fn peek_pending_dto(&self) -> Option<PendingImportDto> {
        self.pending_imports.peek_dto()
    }

    pub fn take_pending_dto(&self) -> Option<PendingImportDto> {
        self.pending_imports.take_dto()
    }

    pub fn take_pending_by_id(&self, pending_id: &str) -> Option<PendingImport> {
        self.pending_imports.take_by_id(pending_id)
    }

    pub fn clear_pending_if_matches(&self, uri: &str) {
        self.pending_imports.clear_matching(uri);
    }

    pub fn clear_all_pending(&self) {
        self.pending_imports.clear_all();
    }

    pub fn set_last_update(&self, info: PqUpdatePayload) {
        if let Ok(mut guard) = self.last_update.lock() { *guard = info; }
    }

    pub fn last_update(&self) -> PqUpdatePayload {
        self.last_update
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| PqUpdatePayload::idle(&current_app_semver().to_string()))
    }

    pub fn list_theme_items(&self) -> Vec<ThemeItem> {
        self.theme_store
            .list_themes()
            .into_iter()
            .map(|id| ThemeItem {
                builtin: BUILTIN_THEMES.contains(&id.as_str()),
                name: format_theme_name(&id),
                stylesheet_url: stylesheet_url_for_theme(&id),
                id,
            })
            .collect()
    }

    pub fn read_local_profiles(&self) -> Vec<ProfileSummary> {
        let Ok(store) = ProfileStore::open(self.data_dir.join("profiles.wal")) else {
            return Vec::new();
        };
        store.list_profiles().into_iter().map(ProfileSummary::from_server_profile).collect()
    }
}

/// Converts a kebab-case theme ID (e.g. `"obsidian-pq"`) into a clean display title.
pub fn format_theme_name(id: &str) -> String {
    if id == "obsidian-pq" { return "Obsidian PQ".to_owned(); }
    if id == "default" { return "Default Dark".to_owned(); }
    id.split(['-', '_'])
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            chars.next().map_or_else(String::new, |f| f.to_ascii_uppercase().to_string() + chars.as_str())
        })
        .collect::<Vec<_>>()
        .join(" ")
}
