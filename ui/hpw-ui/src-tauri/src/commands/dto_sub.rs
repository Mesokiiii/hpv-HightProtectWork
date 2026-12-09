//! Strictly redacted Serde JSON DTO for VPN subscriptions (camelCase).
//!
//! Raw subscription URLs, query tokens, and credentials NEVER cross IPC to JS.

use new_hpw::ipc::commands::RedactedSubscription;
use new_hpw::protocol::partner::PolicyFlags;
use new_hpw::storage::SubscriptionEntry;
use serde::{Deserialize, Serialize};

/// Strictly redacted subscription metadata safe for WebView rendering.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionDto {
    pub tag: String,
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
    pub profile_title: Option<String>,
    pub update_interval_hours: Option<u32>,
    pub support_url: Option<String>,
    pub web_page_url: Option<String>,
    pub announce: Option<String>,
    pub announce_url: Option<String>,
    pub theme_url: Option<String>,
    pub routing_url: Option<String>,
    pub profile_icon_url: Option<String>,
    pub renew_url: Option<String>,
    pub fallback_url: Option<String>,
    pub provider_id: Option<String>,
    pub hwid_required: bool,
    pub hide_settings: bool,
    pub update_always: bool,
    #[serde(default)]
    pub policy_flags: u64,
    #[serde(default)]
    pub hwid_active: Option<u16>,
    #[serde(default)]
    pub hwid_limit: Option<u16>,
    #[serde(default)]
    pub hwid_reset_url: Option<String>,
    #[serde(default)]
    pub mirrors_count: usize,
    #[serde(default)]
    pub is_crypt_verified: bool,
}

impl SubscriptionDto {
    /// Builds a redacted DTO from a daemon IPC v2 [`RedactedSubscription`].
    pub fn from_redacted(s: RedactedSubscription) -> Self {
        let mut policy_flags = 0u64;
        if s.hide_settings { policy_flags |= PolicyFlags::HIDE_SETTINGS; }
        if s.update_always { policy_flags |= PolicyFlags::UPDATE_ALWAYS; }
        if s.hwid_required { policy_flags |= PolicyFlags::HWID_REQUIRED; }
        Self {
            tag: s.tag,
            upload: s.upload,
            download: s.download,
            total: s.total,
            expire: s.expire,
            profile_title: s.profile_title,
            update_interval_hours: s.update_interval_hours,
            support_url: s.support_url,
            web_page_url: s.web_page_url,
            announce: s.announce,
            announce_url: s.announce_url,
            theme_url: s.theme_url,
            routing_url: s.routing_url,
            profile_icon_url: s.profile_icon_url,
            renew_url: s.renew_url,
            fallback_url: s.fallback_url,
            provider_id: s.provider_id,
            hwid_required: s.hwid_required,
            hide_settings: s.hide_settings,
            update_always: s.update_always,
            policy_flags,
            hwid_active: None,
            hwid_limit: None,
            hwid_reset_url: None,
            mirrors_count: 0,
            is_crypt_verified: false,
        }
    }

    /// Builds a redacted DTO from a local WAL [`SubscriptionEntry`] (omits raw `url`).
    pub fn from_entry(e: &SubscriptionEntry) -> Self {
        let m = &e.meta;
        let mut policy_flags = m.policy_flags;
        if m.hide_settings { policy_flags |= PolicyFlags::HIDE_SETTINGS; }
        if m.update_always { policy_flags |= PolicyFlags::UPDATE_ALWAYS; }
        if m.hwid_required { policy_flags |= PolicyFlags::HWID_REQUIRED; }
        let is_crypt_verified = (policy_flags
            & (PolicyFlags::PROV_IMPORTED_CRYPT1 | PolicyFlags::PROV_KEY_PINNED))
            != 0
            || m.provider_pubkey.is_some();
        Self {
            tag: e.tag.clone(),
            upload: m.upload,
            download: m.download,
            total: m.total,
            expire: m.expire,
            profile_title: m.display_title().map(str::to_owned),
            update_interval_hours: m.update_interval_hours,
            support_url: m.support_url.clone(),
            web_page_url: m.web_page_url.clone(),
            announce: m.announce.clone(),
            announce_url: m.announce_url.clone(),
            theme_url: m.theme_url.clone(),
            routing_url: m.routing_url.clone(),
            profile_icon_url: m.profile_icon_url.clone(),
            renew_url: m.renew_url.clone(),
            fallback_url: m.fallback_url.clone(),
            provider_id: m.provider_id.clone(),
            hwid_required: m.hwid_required,
            hide_settings: m.hide_settings,
            update_always: m.update_always,
            policy_flags,
            hwid_active: m.hwid_active,
            hwid_limit: m.hwid_limit,
            hwid_reset_url: m.hwid_reset_url.clone(),
            mirrors_count: m.mirrors.len(),
            is_crypt_verified,
        }
    }
}
