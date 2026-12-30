//! Subscription metadata structure (`SubscriptionMeta`) and policy bit flags.

/// Policy bit 0: hide settings in client UI (`Hide-Settings`).
pub const POLICY_HIDE_SETTINGS: u64 = 1 << 0;
/// Policy bit 8: auto-update subscription on launch (`Update-Always`).
pub const POLICY_UPDATE_ALWAYS: u64 = 1 << 8;
/// Policy bit 16: hardware ID binding required (`Profile-Hwid-Required`).
pub const POLICY_HWID_REQUIRED: u64 = 1 << 16;
/// Lower 32-bit mask permitted from server `X-HPW-Policy` headers.
pub const POLICY_SERVER_MASK: u64 =
    crate::protocol::partner::policy::PolicyFlags::PROVIDER_WRITABLE_MASK;

/// Parsed subscription metadata extracted from HTTP response headers and WAL V5 records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionMeta {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
    pub profile_title: Option<String>,
    pub update_interval_hours: Option<u32>,
    pub support_url: Option<String>,
    pub web_page_url: Option<String>,
    pub announce: Option<String>,
    pub theme_url: Option<String>,
    pub announce_url: Option<String>,
    pub routing_url: Option<String>,
    pub content_disposition_name: Option<String>,
    pub profile_icon_url: Option<String>,
    pub renew_url: Option<String>,
    pub hwid_required: bool,
    pub hide_settings: bool,
    pub extra_headers: Vec<(String, String)>,
    pub fallback_url: Option<String>,
    pub provider_id: Option<String>,
    pub update_always: bool,
    pub policy_flags: u64,
    pub provider_pubkey: Option<[u8; 32]>,
    pub mirrors: Vec<String>,
    pub theme_blake3: Option<[u8; 32]>,
    pub routing_blake3: Option<[u8; 32]>,
    pub manifest_url: Option<String>,
    pub link_expires_at: u64,
    pub hwid_active: Option<u16>,
    pub hwid_limit: Option<u16>,
    pub hwid_reset_url: Option<String>,
    pub stable_sub_id: Option<String>,
    pub body_sig: Option<[u8; 64]>,
}

impl SubscriptionMeta {
    /// Returns the preferred human-readable title (`profile_title` or `content_disposition_name`).
    #[inline]
    pub fn display_title(&self) -> Option<&str> {
        self.profile_title
            .as_deref()
            .or(self.content_disposition_name.as_deref())
    }

    /// Combined upload + download bytes (saturating).
    #[inline]
    pub const fn used_bytes(&self) -> u64 {
        self.upload.saturating_add(self.download)
    }

    /// Remaining quota bytes (saturating at 0).
    #[inline]
    pub const fn remaining_bytes(&self) -> u64 {
        self.total.saturating_sub(self.used_bytes())
    }

    /// Synchronizes legacy boolean flags into `policy_flags` bits `0`, `8`, and `16`.
    #[inline]
    pub fn sync_legacy_policy_bits(&mut self) {
        if self.hide_settings {
            self.policy_flags |= POLICY_HIDE_SETTINGS;
        }
        if self.update_always {
            self.policy_flags |= POLICY_UPDATE_ALWAYS;
        }
        if self.hwid_required {
            self.policy_flags |= POLICY_HWID_REQUIRED;
        }
    }
}
