//! IPC v2 extended daemon command handlers (profiles, subscriptions, net-heal, themes, updates).
//!
//! Enforces strict redaction on all control-plane responses: raw proxy UUIDs, passwords,
//! private keys, Reality secrets, and raw subscription URLs are never serialized over IPC.

use super::secret_redact::{redact_sensitive_text, redact_uris};
use crate::app::daemon::controller::DaemonController;
use crate::app::daemon::service::default_data_dir;
use crate::app::theme::ThemeStore;
use crate::ipc::commands::{IpcCommand, IpcResponse, RedactedProfile, RedactedSubscription};
use crate::os::net::resilience::heal::heal_network_state;
use crate::protocol::SubscriptionRequestOptions;
use crate::storage::SubscriptionEntry;
use crate::updater::pipeline::{UpdateTrustAnchor, VerifiedUpdateInfo};

impl DaemonController {
    /// Dispatches IPC v2 extension commands on [`DaemonController`].
    pub(super) fn handle_v2(&mut self, cmd: IpcCommand) -> IpcResponse {
        match cmd {
            IpcCommand::ListProfiles => self.handle_list_profiles(),
            IpcCommand::ListSubscriptions => self.handle_list_subscriptions(),
            IpcCommand::ImportUri { uri } => self.handle_import_uri(&uri),
            IpcCommand::ImportSub { url, hwid } => self.handle_import_sub(&url, hwid),
            IpcCommand::DeleteProfile { profile_id } => self.handle_delete_profile(&profile_id),
            IpcCommand::NetHeal { dry_run } => self.handle_net_heal(dry_run),
            IpcCommand::ListThemes => self.handle_list_themes(),
            IpcCommand::SetActiveTheme { theme_id } => self.handle_set_active_theme(&theme_id),
            IpcCommand::UpdateStatus => self.handle_update_status(),
            _ => IpcResponse::Error { code: 400, message: "unsupported command".into() },
        }
    }

    fn handle_list_profiles(&self) -> IpcResponse {
        let profiles = self.profiles.list_profiles().into_iter().map(|p| RedactedProfile {
            id: p.id.clone(),
            name: p.name.clone(),
            kind: p.kind.as_str().to_owned(),
            host: p.host.clone(),
            port: p.port,
            security: p.security.clone(),
            balancers_count: p.get_extra("balancers_count").and_then(|s| s.parse().ok()).unwrap_or(0),
            balancer_types: p.get_extra("balancer_types").unwrap_or("").to_owned(),
            outbounds_count: p.get_extra("outbounds_count").and_then(|s| s.parse().ok()).unwrap_or(0),
            sub_tag: p.get_extra("sub_tag").unwrap_or("").to_owned(),
        }).collect();
        IpcResponse::Profiles(profiles)
    }

    fn handle_list_subscriptions(&self) -> IpcResponse {
        let mut subs: Vec<RedactedSubscription> =
            self.profiles.list_subscriptions().into_iter().map(redact_sub_entry).collect();
        subs.sort_by(|a, b| a.tag.cmp(&b.tag));
        IpcResponse::Subscriptions(subs)
    }

    fn handle_import_sub(&mut self, url: &str, hwid: Option<String>) -> IpcResponse {
        self.sync_profiles_from_wal();
        let v2 = self.profiles.settings_v2_or_default();
        let ua = if v2.v2_persisted && !v2.custom_sub_ua.trim().is_empty() { v2.custom_sub_ua }
            else { self.profiles.settings().custom_sub_ua.clone() };
        let mut opts = SubscriptionRequestOptions { hwid, ..SubscriptionRequestOptions::default() };
        if !ua.trim().is_empty() { opts.user_agent = ua; }
        match self.import_subscription_with_options(url, &opts) {
            Ok((_, summary)) => IpcResponse::Ok { message: summary },
            Err(err) => IpcResponse::Error { code: 400, message: redact_sensitive_text(&redact_uris(&err), &[]) },
        }
    }
    fn handle_import_uri(&mut self, uri: &str) -> IpcResponse {
        match self.import_uri(uri) {
            Ok(prof) => IpcResponse::Ok { message: format!("Imported profile '{}' ({})", prof.name, prof.id) },
            Err(err) => IpcResponse::Error { code: 400, message: redact_sensitive_text(&redact_uris(&err), &[]) },
        }
    }
    fn handle_delete_profile(&mut self, profile_id: &str) -> IpcResponse {
        self.sync_profiles_from_wal();
        match self.profiles.remove_profile(profile_id) {
            Ok(true) => {
                if self.active_profile.as_deref() == Some(profile_id) { let _ = self.teardown_session(); }
                self.last_message = format!("Deleted profile {profile_id}");
                IpcResponse::Ok { message: self.last_message.clone() }
            }
            Ok(false) => IpcResponse::Error { code: 404, message: format!("profile '{profile_id}' not found") },
            Err(e) => IpcResponse::Error { code: 500, message: e.to_string() },
        }
    }

    fn handle_net_heal(&mut self, dry_run: bool) -> IpcResponse {
        let fallback_dir;
        let dir = match self.data_dir.as_deref() {
            Some(d) => d,
            None => { fallback_dir = default_data_dir(); &fallback_dir }
        };
        match heal_network_state(dir, false, dry_run || self.dry_run) {
            Ok(report) => {
                let summary = report.format_summary();
                self.last_message = summary.clone();
                IpcResponse::Ok { message: summary }
            }
            Err(e) => IpcResponse::Error { code: 500, message: e.to_string() },
        }
    }

    fn theme_store(&self) -> ThemeStore {
        self.data_dir.as_deref().map_or_else(ThemeStore::in_memory, ThemeStore::open)
    }

    fn handle_list_themes(&self) -> IpcResponse {
        let store = self.theme_store();
        let available = store.list_themes();
        let active = if !self.active_theme.is_empty() { self.active_theme.clone() } else { store.active_theme() };
        IpcResponse::Themes { active, available }
    }

    fn handle_set_active_theme(&mut self, theme_id: &str) -> IpcResponse {
        match self.theme_store().set_active_theme(theme_id) {
            Ok(()) => {
                self.active_theme = theme_id.to_owned();
                self.last_message = format!("Active theme set to {theme_id}");
                IpcResponse::Ok { message: self.last_message.clone() }
            }
            Err(e) => IpcResponse::Error { code: 400, message: e.to_string() },
        }
    }

    fn handle_update_status(&self) -> IpcResponse {
        let info = VerifiedUpdateInfo::idle(UpdateTrustAnchor::current_app_semver());
        IpcResponse::UpdateInfo {
            current_version: env!("CARGO_PKG_VERSION").to_owned(),
            available_version: info.available_version,
            pq_verified: info.pq_signature_verified,
            stage: info.stage.as_str().to_owned(),
            detail: format!("{} (PQ-Hybrid Ed25519+WOTS+/SHA3-512+BLAKE3 ready)", info.detail),
        }
    }
}

fn redact_sub_entry(entry: &SubscriptionEntry) -> RedactedSubscription {
    let m = &entry.meta;
    RedactedSubscription {
        tag: entry.tag.clone(),
        upload: m.upload, download: m.download, total: m.total, expire: m.expire,
        profile_title: m.profile_title.clone(), update_interval_hours: m.update_interval_hours,
        support_url: m.support_url.clone(), web_page_url: m.web_page_url.clone(),
        announce: m.announce.clone(), announce_url: m.announce_url.clone(),
        theme_url: m.theme_url.clone(), routing_url: m.routing_url.clone(),
        profile_icon_url: m.profile_icon_url.clone(), renew_url: m.renew_url.clone(),
        fallback_url: None, provider_id: m.provider_id.clone(),
        hwid_required: m.hwid_required, hide_settings: m.hide_settings, update_always: m.update_always,
    }
}
