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
}

impl RouteRuleStore {
    /// Opens or creates a route-rule WAL at `path` and replays live rules.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let mut wal = WalFile::open(path)?;
        let mut rules = BTreeMap::new();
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
                _ => {}
            }
        }
        Ok(Self {
            wal,
            rules,
            next_id: max_id.saturating_add(1),
        })
    }

    /// Appends a new custom routing rule and returns its assigned rule ID.
    pub fn add_rule(
        &mut self,
        match_kind: RouteMatchKind,
        pattern: impl Into<String>,
        action: RouteAction,
    ) -> Result<u64, StorageError> {
        let pattern = pattern.into().trim().to_owned();
        validate_route_rule(match_kind, &pattern)?;
        let id = self.next_id;
        let rule = RouteRule { id, match_kind, pattern, action };
        let payload = encode_route_rule(&rule)?;
        self.wal.append(kind::ROUTE_PUT, &payload)?;
        self.next_id = id.saturating_add(1);
        self.rules.insert(id, rule);
        Ok(id)
    }

    /// Removes a rule by `id`, appending a durable tombstone.
    pub fn remove_rule(&mut self, id: u64) -> Result<bool, StorageError> {
        if self.rules.remove(&id).is_none() {
            return Ok(false);
        }
        self.wal.append(kind::ROUTE_DEL, &id.to_le_bytes())?;
        Ok(true)
    }

    /// Clears all persisted custom routing rules.
    pub fn clear(&mut self) -> Result<(), StorageError> {
        self.wal.append(kind::ROUTE_CLEAR, &[])?;
        self.rules.clear();
        Ok(())
    }

    /// Looks up a rule by ID.
    pub fn get_rule(&self, id: u64) -> Option<&RouteRule> {
        self.rules.get(&id)
    }

    /// Returns all live rules in deterministic ID order.
    pub fn list_rules(&self) -> Vec<RouteRule> {
        self.rules.values().cloned().collect()
    }

    /// Returns the number of live custom routing rules.
    #[inline]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if no custom rules are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Atomically compacts the WAL to retain only live routing rules.
    pub fn compact(&mut self) -> Result<(), StorageError> {
        let mut live = Vec::with_capacity(self.rules.len());
        for rule in self.rules.values() {
            live.push((kind::ROUTE_PUT, encode_route_rule(rule)?));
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
                RouteMatchKind::CidrV4 => {
                    if let Ok((ip, pfx)) = parse_cidr_v4(&r.pattern) {
                        engine.add_cidr_v4(ip, pfx, r.action);
                    }
                }
                RouteMatchKind::CidrV6 => {
                    if let Ok((ip, pfx)) = parse_cidr_v6(&r.pattern) {
                        engine.add_cidr_v6(ip, pfx, r.action);
                    }
                }
                RouteMatchKind::Process => {
                    engine.per_app_mut().add_override(&r.pattern, r.action);
                }
            }
        }
    }
}

fn decode_id(bytes: &[u8]) -> Result<u64, StorageError> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| StorageError::InvalidFormat("invalid route tombstone"))?;
    Ok(u64::from_le_bytes(arr))
}
