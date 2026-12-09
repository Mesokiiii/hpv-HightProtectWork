//! Subscription and settings persistence methods for [`ProfileStore`].

use crate::protocol::SubscriptionMeta;
use crate::storage::format::record::kind;
use crate::storage::store::profiles::ProfileStore;
use crate::storage::store::settings::AppSettings;
use crate::storage::store::sub_codec::{encode_subscription, SubscriptionEntry};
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
        let payload = encode_subscription(&entry);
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

    /// Removes a subscription entry by `tag`.
    pub fn remove_subscription(&mut self, tag: &str) -> Result<bool, StorageError> {
        if self.subscriptions.remove(tag).is_none() {
            return Ok(false);
        }
        self.wal.append(kind::SUBSCRIPTION_DEL, tag.as_bytes())?;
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
}

impl Drop for ProfileStore {
    fn drop(&mut self) {
        for profile in self.profiles.values_mut() {
            profile.zeroize_secrets();
        }
    }
}
