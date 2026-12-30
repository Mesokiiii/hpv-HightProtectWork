//! Case-insensitive O(1) open-addressing per-app split-tunnel matcher.

use super::app_hash::{eq_lower, extract_basename, fnv1a_lower, to_lower_box};
use super::rule::RouteAction;

const EMPTY_SLOT: u32 = u32::MAX;

/// Per-application split-tunneling mode.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub enum PerAppMode {
    /// All applications enter the normal domain/IP/LAN routing pipeline.
    #[default]
    AllProxy = 0,
    /// Only listed applications enter the routing pipeline; unlisted bypass (`Direct`).
    OnlyListed = 1,
    /// Listed applications bypass (`Direct`); unlisted enter the routing pipeline.
    ExcludeListed = 2,
}

#[derive(Clone, Debug)]
struct AppEntry {
    name_lower: Box<[u8]>,
    hash: u64,
    listed: bool,
    override_action: Option<RouteAction>,
}

/// Zero-allocation-lookup O(1) per-app split-tunnel and override table.
#[derive(Clone, Debug, Default)]
pub struct PerAppMatcher {
    mode: PerAppMode,
    slots: Vec<u32>,
    entries: Vec<AppEntry>,
}

impl PerAppMatcher {
    pub fn new(mode: PerAppMode) -> Self {
        Self { mode, slots: Vec::new(), entries: Vec::new() }
    }

    #[inline] pub fn mode(&self) -> PerAppMode { self.mode }
    #[inline] pub fn set_mode(&mut self, mode: PerAppMode) { self.mode = mode; }
    #[inline] pub fn len(&self) -> usize { self.entries.len() }
    #[inline] pub fn is_empty(&self) -> bool { self.entries.is_empty() }
    pub fn clear(&mut self) { self.slots.clear(); self.entries.clear(); }

    /// Registers an executable name or full path in the split-tunnel list.
    pub fn add_app(&mut self, exe_name: &str) {
        let base = extract_basename(exe_name);
        if !base.is_empty() {
            let idx = self.get_or_insert(base);
            self.entries[idx].listed = true;
        }
    }

    /// Sets an explicit routing action override for an executable (highest priority).
    pub fn add_override(&mut self, exe_name: &str, action: RouteAction) {
        let base = extract_basename(exe_name);
        if !base.is_empty() {
            let idx = self.get_or_insert(base);
            self.entries[idx].override_action = Some(action);
        }
    }

    /// Returns `true` if `exe_name` (basename, case-insensitive) is in the list.
    #[inline]
    pub fn contains(&self, exe_name: &str) -> bool {
        self.find_entry(extract_basename(exe_name)).map_or(false, |i| self.entries[i].listed)
    }

    /// Evaluates per-app rules in O(1) with zero heap allocations.
    #[inline]
    pub fn decide(&self, exe_name: &str) -> Option<RouteAction> {
        let base = extract_basename(exe_name);
        if base.is_empty() {
            return matches!(self.mode, PerAppMode::OnlyListed).then_some(RouteAction::Direct);
        }
        let entry = self.find_entry(base).map(|i| &self.entries[i]);
        if let Some(act) = entry.and_then(|e| e.override_action) {
            return Some(act);
        }
        let listed = entry.map_or(false, |e| e.listed);
        match self.mode {
            PerAppMode::AllProxy => None,
            PerAppMode::ExcludeListed => listed.then_some(RouteAction::Direct),
            PerAppMode::OnlyListed => (!listed).then_some(RouteAction::Direct),
        }
    }

    #[inline]
    fn find_entry(&self, base: &[u8]) -> Option<usize> {
        if self.slots.is_empty() || base.is_empty() {
            return None;
        }
        let (hash, mask) = (fnv1a_lower(base), self.slots.len() - 1);
        let mut pos = (hash as usize) & mask;
        loop {
            let slot = self.slots[pos];
            if slot == EMPTY_SLOT {
                return None;
            }
            let e = &self.entries[slot as usize];
            if e.hash == hash && eq_lower(&e.name_lower, base) {
                return Some(slot as usize);
            }
            pos = (pos + 1) & mask;
        }
    }

    fn get_or_insert(&mut self, base: &[u8]) -> usize {
        if let Some(idx) = self.find_entry(base) {
            return idx;
        }
        if self.slots.is_empty() || (self.entries.len() + 1) * 4 >= self.slots.len() * 3 {
            self.rehash((self.slots.len() * 2).max(16));
        }
        let (hash, idx) = (fnv1a_lower(base), self.entries.len());
        self.entries.push(AppEntry {
            name_lower: to_lower_box(base),
            hash,
            listed: false,
            override_action: None,
        });
        self.place_slot(idx as u32, hash);
        idx
    }

    fn rehash(&mut self, new_cap: usize) {
        self.slots.clear();
        self.slots.resize(new_cap, EMPTY_SLOT);
        for i in 0..self.entries.len() {
            let h = self.entries[i].hash;
            self.place_slot(i as u32, h);
        }
    }

    fn place_slot(&mut self, entry_idx: u32, hash: u64) {
        let mask = self.slots.len() - 1;
        let mut pos = (hash as usize) & mask;
        while self.slots[pos] != EMPTY_SLOT {
            pos = (pos + 1) & mask;
        }
        self.slots[pos] = entry_idx;
    }
}
