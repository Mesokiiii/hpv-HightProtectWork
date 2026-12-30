//! WAL-backed `ProfileStore` for `ServerProfile`, `SubscriptionMeta`, and `AppSettings`.

use std::collections::BTreeMap;
use std::path::Path;

use crate::protocol::ServerProfile;
use crate::storage::format::record::kind;
use crate::storage::format::wal::WalFile;
use crate::storage::store::profile_codec::{decode_profile, encode_profile};
use crate::storage::store::settings::AppSettings;
use crate::storage::store::settings_v2::AppSettingsV2;
use crate::storage::store::sub_codec::{
    decode_subscription, try_encode_subscription, SubscriptionEntry,
};
use crate::storage::StorageError;

/// Crash-safe WAL store persisting server profiles, subscriptions, and settings.
pub struct ProfileStore {
    pub(super) wal: WalFile,
    pub(super) profiles: BTreeMap<String, ServerProfile>,
    pub(super) subscriptions: BTreeMap<String, SubscriptionEntry>,
    pub(super) settings: AppSettings,
    pub(super) settings_v2: Option<AppSettingsV2>,
    pub(super) unknown_records: Vec<(u16, u64, Vec<u8>)>,
}

impl ProfileStore {
    /// Opens or creates a profile WAL at `path` and replays live state.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let mut wal = WalFile::open(path)?;
        let mut profiles: BTreeMap<String, ServerProfile> = BTreeMap::new();
        let mut subscriptions = BTreeMap::new();
        let mut settings = AppSettings::default();
        let mut settings_v2 = None;
        let mut unknown_records = Vec::new();

        for rec in wal.replay()? {
            match rec.kind {
                kind::PROFILE_PUT => {
                    let p = decode_profile(&rec.payload)?;
                    if let Some(mut old) = profiles.insert(p.id.clone(), p) {
                        old.zeroize_secrets();
                    }
                }
                kind::PROFILE_DEL => {
                    let id = decode_tombstone(&rec.payload)?;
                    if let Some(mut old) = profiles.remove(&id) {
                        old.zeroize_secrets();
                    }
                }
                kind::SUBSCRIPTION_PUT => {
                    let sub = decode_subscription(&rec.payload)?;
                    subscriptions.insert(sub.tag.clone(), sub);
                }
                kind::SUBSCRIPTION_DEL => {
                    let tag = decode_tombstone(&rec.payload)?;
                    subscriptions.remove(&tag);
                }
                kind::SETTINGS => settings = AppSettings::decode(&rec.payload)?,
                kind::SETTINGS_V2 => {
                    let mut v2 = AppSettingsV2::decode(&rec.payload)?;
                    v2.v2_persisted = true;
                    settings_v2 = Some(v2);
                }
                other => unknown_records.push((other, rec.seq, rec.payload)),
            }
        }

        Ok(Self { wal, profiles, subscriptions, settings, settings_v2, unknown_records })
    }

    /// Inserts or updates a server profile, auto-finalizing its `id` if empty.
    pub fn upsert_profile(&mut self, mut profile: ServerProfile) -> Result<String, StorageError> {
        if profile.id.is_empty() {
            profile.finalize_id();
        }
        let payload = encode_profile(&profile)?;
        self.wal.append(kind::PROFILE_PUT, &payload)?;
        let id = profile.id.clone();
        if let Some(mut old) = self.profiles.insert(id.clone(), profile) {
            old.zeroize_secrets();
        }
        Ok(id)
    }

    /// Looks up a profile by exact `id`.
    pub fn get_profile(&self, id: &str) -> Option<&ServerProfile> {
        self.profiles.get(id)
    }

    /// Looks up a profile by exact `id` or case-insensitive display `name` (tag).
    pub fn find_by_tag(&self, tag: &str) -> Option<&ServerProfile> {
        self.profiles
            .get(tag)
            .or_else(|| self.profiles.values().find(|p| p.name.eq_ignore_ascii_case(tag)))
    }

    /// Returns all stored profiles in deterministic ID order.
    pub fn list_profiles(&self) -> Vec<&ServerProfile> {
        self.profiles.values().collect()
    }

    /// Persists a tombstone before removing a profile and zeroizing in-memory secrets.
    pub fn remove_profile(&mut self, id: &str) -> Result<bool, StorageError> {
        if !self.profiles.contains_key(id) {
            return Ok(false);
        }
        self.wal.append(kind::PROFILE_DEL, id.as_bytes())?;
        if let Some(mut removed) = self.profiles.remove(id) {
            removed.zeroize_secrets();
        }
        Ok(true)
    }

    /// Atomically compacts the WAL, retaining live records and unknown future kinds.
    pub fn compact(&mut self) -> Result<(), StorageError> {
        let cap = self.profiles.len() + self.subscriptions.len() + self.unknown_records.len() + 2;
        let mut live = Vec::with_capacity(cap);
        live.push((kind::SETTINGS, self.settings.encode()?));
        if let Some(ref v2) = self.settings_v2 {
            live.push((kind::SETTINGS_V2, v2.encode()?));
        }
        for p in self.profiles.values() {
            live.push((kind::PROFILE_PUT, encode_profile(p)?));
        }
        for sub in self.subscriptions.values() {
            live.push((kind::SUBSCRIPTION_PUT, try_encode_subscription(sub)?));
        }
        for (k, _seq, payload) in &self.unknown_records {
            live.push((*k, payload.clone()));
        }
        self.wal.compact(&live)
    }

    /// Returns counts of live `(profiles, subscriptions)`.
    #[inline]
    pub fn counts(&self) -> (usize, usize) {
        (self.profiles.len(), self.subscriptions.len())
    }
}

fn decode_tombstone(bytes: &[u8]) -> Result<String, StorageError> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| StorageError::InvalidFormat("invalid UTF-8 tombstone key"))
}
