//! Subscription and settings persistence methods for [`ProfileStore`].

use crate::protocol::SubscriptionMeta;
use crate::storage::format::record::kind;
use crate::storage::store::profiles::ProfileStore;
use crate::storage::store::settings::AppSettings;
use crate::storage::store::settings_v2::AppSettingsV2;
use crate::storage::store::sub_codec::{try_encode_subscription, SubscriptionEntry};
use crate::storage::StorageError;

impl ProfileStore {
    /// Inserts or updates a subscription entry keyed by `tag`.
    pub fn upsert_subscription(
        &mut self,
        tag: impl Into<String>,
        url: impl Into<String>,
        meta: SubscriptionMeta,
    ) -> Result<(), StorageError> {
        let entry = SubscriptionEntry {
            tag: tag.into(),
            url: url.into(),
            meta,
        };
        let payload = try_encode_subscription(&entry)?;
        self.wal.append(kind::SUBSCRIPTION_PUT, &payload)?;
        self.subscriptions.insert(entry.tag.clone(), entry);
        Ok(())
    }

    /// Looks up a subscription entry by `tag`.
    pub fn get_subscription(&self, tag: &str) -> Option<&SubscriptionEntry> {
        self.subscriptions.get(tag)
    }

    /// Returns all persisted subscription entries.
    pub fn list_subscriptions(&self) -> Vec<&SubscriptionEntry> {
        self.subscriptions.values().collect()
    }

    /// Persists a tombstone before removing a subscription entry by `tag`.
    pub fn remove_subscription(&mut self, tag: &str) -> Result<bool, StorageError> {
        if !self.subscriptions.contains_key(tag) {
            return Ok(false);
        }
        self.wal.append(kind::SUBSCRIPTION_DEL, tag.as_bytes())?;
        self.subscriptions.remove(tag);
        Ok(true)
    }

    /// Returns the currently persisted [`AppSettings`].
    #[inline]
    pub fn settings(&self) -> &AppSettings {
        &self.settings
    }

    /// Persists updated [`AppSettings`] to the WAL.
    pub fn save_settings(&mut self, settings: AppSettings) -> Result<(), StorageError> {
        let payload = settings.encode()?;
        self.wal.append(kind::SETTINGS, &payload)?;
        self.settings = settings;
        Ok(())
    }

    /// Returns the persisted companion [`AppSettingsV2`] if present in the WAL.
    #[inline]
    pub fn settings_v2(&self) -> Option<&AppSettingsV2> {
        self.settings_v2.as_ref()
    }

    /// Returns `true` iff a `kind::SETTINGS_V2` record has been persisted/replayed in this WAL.
    #[inline]
    pub fn has_settings_v2(&self) -> bool {
        self.settings_v2.is_some()
    }

    /// Returns persisted [`AppSettingsV2`] (with `v2_persisted == true`) or defaults (`false`).
    #[inline]
    pub fn settings_v2_or_default(&self) -> AppSettingsV2 {
        self.settings_v2.clone().unwrap_or_default()
    }

    /// Persists companion [`AppSettingsV2`] under `kind::SETTINGS_V2` (100% V1 WAL-compatible).
    pub fn save_settings_v2(&mut self, mut settings: AppSettingsV2) -> Result<(), StorageError> {
        let payload = settings.encode()?;
        self.wal.append(kind::SETTINGS_V2, &payload)?;
        settings.v2_persisted = true;
        self.settings_v2 = Some(settings);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn force_wal_exhausted_for_test(&mut self) {
        self.wal.force_seq_exhausted_for_test();
    }
}

impl Drop for ProfileStore {
    fn drop(&mut self) {
        for profile in self.profiles.values_mut() {
            profile.zeroize_secrets();
        }
    }
}
