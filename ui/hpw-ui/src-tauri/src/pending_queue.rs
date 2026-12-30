//! Thread-safe bounded pending deep-link store keyed by one-time `pendingId`.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use crate::deep_link::{generate_pending_id, PendingImport, PendingImportDto};

const MAX_PENDING_IMPORTS: usize = 16;

#[derive(Default)]
struct InnerQueue {
    by_id: HashMap<String, PendingImport>,
    order: VecDeque<String>,
    notify_queue: VecDeque<String>,
}

/// Bounded in-memory vault holding real `raw_uri` values strictly in Rust.
#[derive(Default)]
pub struct PendingImportVault {
    inner: Mutex<InnerQueue>,
}

impl PendingImportVault {
    /// Registers `pending` under a fresh CSPRNG `pendingId` and returns a redacted DTO.
    pub fn insert(&self, pending: PendingImport, notify: bool) -> PendingImportDto {
        let pending_id = generate_pending_id();
        let dto = pending.to_redacted_dto(pending_id.clone());
        if let Ok(mut st) = self.inner.lock() {
            while st.order.len() >= MAX_PENDING_IMPORTS {
                if let Some(old_id) = st.order.pop_front() {
                    st.by_id.remove(&old_id);
                    st.notify_queue.retain(|id| id != &old_id);
                }
            }
            st.order.push_back(pending_id.clone());
            if notify {
                st.notify_queue.push_back(pending_id.clone());
            }
            st.by_id.insert(pending_id, pending);
        }
        dto
    }

    /// Peeks at the next unacknowledged deep-link preview DTO without popping it.
    pub fn peek_dto(&self) -> Option<PendingImportDto> {
        let st = self.inner.lock().ok()?;
        let id = st.notify_queue.front()?;
        st.by_id.get(id).map(|p| p.to_redacted_dto(id.clone()))
    }

    /// Pops the next notification preview while keeping its `pendingId` alive for confirmation.
    pub fn take_dto(&self) -> Option<PendingImportDto> {
        let mut st = self.inner.lock().ok()?;
        while let Some(id) = st.notify_queue.pop_front() {
            if let Some(p) = st.by_id.get(&id) {
                return Some(p.to_redacted_dto(id));
            }
        }
        None
    }

    /// Atomically consumes a server-stored `PendingImport` by its one-time `pendingId`.
    pub fn take_by_id(&self, pending_id: &str) -> Option<PendingImport> {
        let mut st = self.inner.lock().ok()?;
        st.order.retain(|id| id != pending_id);
        st.notify_queue.retain(|id| id != pending_id);
        st.by_id.remove(pending_id)
    }

    /// Removes all entries whose raw URI matches `uri`.
    pub fn clear_matching(&self, uri: &str) {
        if let Ok(mut st) = self.inner.lock() {
            let doomed: Vec<String> = st
                .by_id
                .iter()
                .filter(|(_, p)| p.raw_uri == uri)
                .map(|(k, _)| k.clone())
                .collect();
            for id in doomed {
                st.by_id.remove(&id);
                st.order.retain(|x| x != &id);
                st.notify_queue.retain(|x| x != &id);
            }
        }
    }

    /// Drops all queued entries and stored raw URIs.
    pub fn clear_all(&self) {
        if let Ok(mut st) = self.inner.lock() {
            *st = InnerQueue::default();
        }
    }
}
