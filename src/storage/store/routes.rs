//! WAL-backed `RouteRuleStore` for custom Direct/Proxy/Block domain, CIDR, and per-app rules.

use std::collections::BTreeMap;
use std::path::Path;

use crate::routing::{RouteAction, RoutingEngine};
use crate::storage::format::record::kind;
use crate::storage::format::wal::WalFile;
use crate::storage::store::route_codec::{
    decode_route_rule, encode_route_rule, parse_cidr_v4, parse_cidr_v6, validate_route_rule,
    RouteMatchKind, RouteRule,
};
use crate::storage::StorageError;

/// Crash-safe WAL store persisting custom domain, CIDR, and per-app routing rules.
pub struct RouteRuleStore {
    wal: WalFile,
    rules: BTreeMap<u64, RouteRule>,
    next_id: u64,
    id_exhausted: bool,
    unknown_records: Vec<(u16, u64, Vec<u8>)>,
}

impl RouteRuleStore {
    /// Opens or creates a route-rule WAL at `path` and replays live rules.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let mut wal = WalFile::open(path)?;
        let mut rules = BTreeMap::new();
        let mut unknown_records = Vec::new();
        let mut max_id = 0u64;

        for rec in wal.replay()? {
            match rec.kind {
                kind::ROUTE_PUT => {
                    let rule = decode_route_rule(&rec.payload)?;
                    max_id = max_id.max(rule.id);
                    rules.insert(rule.id, rule);
                }
                kind::ROUTE_DEL => {
                    let id = decode_id(&rec.payload)?;
                    rules.remove(&id);
                }
                kind::ROUTE_CLEAR => rules.clear(),
                other => unknown_records.push((other, rec.seq, rec.payload)),
            }
        }
        let (next_id, id_exhausted) = match max_id.checked_add(1) {
            Some(n) => (n, false),
            None => (u64::MAX, true),
        };
        Ok(Self { wal, rules, next_id, id_exhausted, unknown_records })
    }

    /// Appends a new custom routing rule and returns its assigned rule ID.
    pub fn add_rule(
        &mut self,
        match_kind: RouteMatchKind,
        pattern: impl Into<String>,
        action: RouteAction,
    ) -> Result<u64, StorageError> {
        if self.id_exhausted {
            return Err(StorageError::InvalidFormat("route rule ID space exhausted"));
        }
        let pattern = pattern.into().trim().to_owned();
        validate_route_rule(match_kind, &pattern)?;
        let id = self.next_id;
        let rule = RouteRule { id, match_kind, pattern, action };
        let payload = encode_route_rule(&rule)?;
        self.wal.append(kind::ROUTE_PUT, &payload)?;
        match id.checked_add(1) {
            Some(n) => self.next_id = n,
            None => self.id_exhausted = true,
        }
        self.rules.insert(id, rule);
        Ok(id)
    }

    /// Persists a tombstone before removing a rule by `id`.
    pub fn remove_rule(&mut self, id: u64) -> Result<bool, StorageError> {
        if !self.rules.contains_key(&id) {
            return Ok(false);
        }
        self.wal.append(kind::ROUTE_DEL, &id.to_le_bytes())?;
        self.rules.remove(&id);
        Ok(true)
    }

    /// Clears all persisted custom routing rules.
    pub fn clear(&mut self) -> Result<(), StorageError> {
        self.wal.append(kind::ROUTE_CLEAR, &[])?;
        self.rules.clear();
        Ok(())
    }

    /// Looks up a rule by ID.
    pub fn get_rule(&self, id: u64) -> Option<&RouteRule> { self.rules.get(&id) }

    /// Returns all live rules in deterministic ID order.
    pub fn list_rules(&self) -> Vec<RouteRule> { self.rules.values().cloned().collect() }

    /// Returns the number of live custom routing rules.
    #[inline]
    pub fn len(&self) -> usize { self.rules.len() }

    /// Returns `true` if no custom rules are stored.
    #[inline]
    pub fn is_empty(&self) -> bool { self.rules.is_empty() }

    /// Atomically compacts the WAL, retaining live routing rules and unknown record kinds.
    pub fn compact(&mut self) -> Result<(), StorageError> {
        let mut live = Vec::with_capacity(self.rules.len() + self.unknown_records.len());
        for rule in self.rules.values() {
            live.push((kind::ROUTE_PUT, encode_route_rule(rule)?));
        }
        for (k, _seq, payload) in &self.unknown_records {
            live.push((*k, payload.clone()));
        }
        self.wal.compact(&live)
    }

    /// Hydrates all stored domain, CIDR, and per-app rules into a [`RoutingEngine`].
    pub fn apply_to_engine(&self, engine: &mut RoutingEngine) {
        for r in self.rules.values() {
            match r.match_kind {
                RouteMatchKind::DomainExact => engine.add_domain_exact(&r.pattern, r.action),
                RouteMatchKind::DomainSuffix => engine.add_domain_suffix(&r.pattern, r.action),
                RouteMatchKind::DomainKeyword => engine.add_domain_keyword(&r.pattern, r.action),
                RouteMatchKind::CidrV4 => if let Ok((ip, pfx)) = parse_cidr_v4(&r.pattern) {
                    engine.add_cidr_v4(ip, pfx, r.action);
                },
                RouteMatchKind::CidrV6 => if let Ok((ip, pfx)) = parse_cidr_v6(&r.pattern) {
                    engine.add_cidr_v6(ip, pfx, r.action);
                },
                RouteMatchKind::Process => engine.per_app_mut().add_override(&r.pattern, r.action),
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn force_wal_exhausted_for_test(&mut self) {
        self.wal.force_seq_exhausted_for_test();
    }
}

fn decode_id(bytes: &[u8]) -> Result<u64, StorageError> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| StorageError::InvalidFormat("invalid route tombstone"))?;
    Ok(u64::from_le_bytes(arr))
}
