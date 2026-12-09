//! Cache-friendly reverse-byte domain trie supporting exact, suffix, and keyword rules.

use super::domain_arena::DomainArena;
use super::domain_node::{
    ascii_lower, contains_ascii_icase, to_lower_boxed, trim_domain, NONE,
};

/// Flat-arena reverse-byte domain matcher with O(L) zero-allocation lookups.
///
/// Precedence in [`Self::match_domain`]:
/// 1. Exact domain match (`insert_exact`)
/// 2. Longest label-boundary suffix match (`insert_suffix`)
/// 3. Substring keyword match (`insert_keyword`, GeoSite `Plain` rules)
#[derive(Clone, Debug)]
pub struct DomainTrie<V> {
    arena: DomainArena,
    values: Vec<V>,
    keywords: Vec<(Box<[u8]>, u32)>,
    len: usize,
}

impl<V> Default for DomainTrie<V> {
    fn default() -> Self { Self::new() }
}

impl<V> DomainTrie<V> {
    pub fn new() -> Self { Self::with_capacity(0, 0) }

    pub fn with_capacity(node_cap: usize, val_cap: usize) -> Self {
        Self {
            arena: DomainArena::with_capacity(node_cap),
            values: Vec::with_capacity(val_cap),
            keywords: Vec::new(),
            len: 0,
        }
    }

    #[inline] pub fn len(&self) -> usize { self.len }
    #[inline] pub fn is_empty(&self) -> bool { self.len == 0 }
    #[inline] pub fn node_count(&self) -> usize { self.arena.node_count() }

    pub fn clear(&mut self) {
        self.arena.clear();
        self.values.clear();
        self.keywords.clear();
        self.len = 0;
    }

    /// Inserts a suffix rule: `"google.com"` matches `"google.com"` and `"a.b.google.com"`,
    /// but never `"notgoogle.com"`.
    pub fn insert_suffix(&mut self, domain: &str, v: V) {
        let bytes = trim_domain(domain, true);
        if bytes.is_empty() {
            return;
        }
        let idx = self.arena.insert_reversed_path(bytes) as usize;
        let slot = self.arena.nodes[idx].suffix_val;
        let new_slot = self.upsert_val(slot, v);
        self.arena.nodes[idx].suffix_val = new_slot;
    }

    /// Inserts an exact full-domain rule (case-insensitive, trailing dot ignored).
    pub fn insert_exact(&mut self, domain: &str, v: V) {
        let bytes = trim_domain(domain, false);
        if bytes.is_empty() {
            return;
        }
        let idx = self.arena.insert_reversed_path(bytes) as usize;
        let slot = self.arena.nodes[idx].exact_val;
        let new_slot = self.upsert_val(slot, v);
        self.arena.nodes[idx].exact_val = new_slot;
    }

    /// Inserts an ASCII case-insensitive substring rule (GeoSite `Plain` type).
    pub fn insert_keyword(&mut self, keyword: &str, v: V) {
        let bytes = keyword.trim().as_bytes();
        if bytes.is_empty() {
            return;
        }
        let val_idx = self.values.len() as u32;
        self.values.push(v);
        self.keywords.push((to_lower_boxed(bytes), val_idx));
        self.len += 1;
    }

    /// Matches `domain` in O(L) with zero heap allocations.
    pub fn match_domain(&self, domain: &str) -> Option<&V> {
        let bytes = trim_domain(domain, false);
        if bytes.is_empty() {
            return None;
        }
        let mut best_suffix = NONE;
        let mut i = bytes.len() - 1;
        let mut cur = self.arena.find_root(ascii_lower(bytes[i]));
        while cur != NONE {
            let node = &self.arena.nodes[cur as usize];
            if i == 0 {
                if node.exact_val != NONE {
                    return Some(&self.values[node.exact_val as usize]);
                }
                if node.suffix_val != NONE {
                    best_suffix = node.suffix_val;
                }
                break;
            }
            let next_b = ascii_lower(bytes[i - 1]);
            if next_b == b'.' && node.suffix_val != NONE {
                best_suffix = node.suffix_val;
            }
            i -= 1;
            cur = self.arena.find_child(cur, next_b);
        }
        if best_suffix != NONE {
            return Some(&self.values[best_suffix as usize]);
        }
        for (kw, val_idx) in &self.keywords {
            if contains_ascii_icase(bytes, kw) {
                return Some(&self.values[*val_idx as usize]);
            }
        }
        None
    }

    fn upsert_val(&mut self, slot: u32, v: V) -> u32 {
        if slot == NONE {
            let idx = self.values.len() as u32;
            self.values.push(v);
            self.len += 1;
            idx
        } else {
            self.values[slot as usize] = v;
            slot
        }
    }
}
