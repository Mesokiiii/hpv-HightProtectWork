//! Shared managed Tauri application state (`AppBackendState`).

use std::path::PathBuf;
use std::sync::Mutex;

use new_hpw::app::daemon::service::default_data_dir;
use new_hpw::app::theme::{ThemeStore, BUILTIN_THEMES};
use new_hpw::storage::ProfileStore;
use new_hpw::updater::pipeline::current_app_semver;

use crate::commands::dto::{PqUpdatePayload, ProfileSummary, ThemeItem};
use crate::deep_link::PendingImport;
use crate::ipc_client::{DaemonClient, IpcEndpointConfig};
use crate::theme_proto::stylesheet_url_for_theme;

/// Thread-safe backend state managed by Tauri across commands and protocol handlers.
pub struct AppBackendState {
    pub ipc: DaemonClient,
    pub data_dir: PathBuf,
    pub theme_store: ThemeStore,
    pending_import: Mutex<Option<PendingImport>>,
    last_update: Mutex<PqUpdatePayload>,
}

impl AppBackendState {
    /// Initializes backend state using `ipc_cfg` and default user-scoped `data_dir`.
    pub fn new(ipc_cfg: IpcEndpointConfig) -> Self {
        let data_dir = default_data_dir();
        let theme_store = ThemeStore::open(&data_dir);
        let initial_upd = PqUpdatePayload::idle(&current_app_semver().to_string());
        Self {
            ipc: DaemonClient::new(ipc_cfg),
            data_dir,
            theme_store,
            pending_import: Mutex::new(None),
            last_update: Mutex::new(initial_upd),
        }
    }

    /// Queues a redacted deep-link import awaiting explicit user confirmation.
    pub fn set_pending_import(&self, pending: PendingImport) {
        if let Ok(mut guard) = self.pending_import.lock() {
            *guard = Some(pending);
        }
    }

    /// Peeks at any queued pending import without removing it.
    pub fn peek_pending_import(&self) -> Option<PendingImport> {
        self.pending_import.lock().ok().and_then(|g| g.clone())
    }

    /// Atomically takes and clears any queued pending import.
    pub fn take_pending_import(&self) -> Option<PendingImport> {
        self.pending_import.lock().ok().and_then(|mut g| g.take())
    }

    /// Clears pending import if its raw URI matches `uri`.
    pub fn clear_pending_if_matches(&self, uri: &str) {
        if let Ok(mut guard) = self.pending_import.lock() {
            if guard.as_ref().is_some_and(|p| p.raw_uri == uri) {
                *guard = None;
            }
        }
    }

    /// Updates cached post-quantum update verification state.
    pub fn set_last_update(&self, info: PqUpdatePayload) {
        if let Ok(mut guard) = self.last_update.lock() {
            *guard = info;
        }
    }

    /// Returns the most recent post-quantum update verification snapshot.
    pub fn last_update(&self) -> PqUpdatePayload {
        self.last_update
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| PqUpdatePayload::idle(&current_app_semver().to_string()))
    }

    /// Builds sorted UI theme metadata items with OS-exact stylesheet URLs.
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

    /// Reads redacted profile summaries from local WAL fallback when `hpwd` is offline.
    pub fn read_local_profiles(&self) -> Vec<ProfileSummary> {
        let wal = self.data_dir.join("profiles.wal");
        let Ok(store) = ProfileStore::open(&wal) else {
            return Vec::new();
        };
        store
            .list_profiles()
            .into_iter()
            .map(ProfileSummary::from_server_profile)
            .collect()
    }
}

/// Converts a kebab-case theme ID (e.g. `"obsidian-pq"`) into a clean display title.
pub fn format_theme_name(id: &str) -> String {
    if id == "obsidian-pq" {
        return "Obsidian PQ".to_owned();
    }
    if id == "default" {
        return "Default Dark".to_owned();
    }
    id.split(['-', '_'])
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}
