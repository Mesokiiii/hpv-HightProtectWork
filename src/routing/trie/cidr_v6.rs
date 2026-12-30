//! Compact flat-arena binary radix trie for IPv6 CIDR longest-prefix match.

use super::cidr_bits::{bit_at_v6, common_prefix_v6, mask_v6, NodeV6, NONE};

/// Path-compressed binary radix trie for O(128) worst-case IPv6 LPM lookups.
#[derive(Clone, Debug)]
pub struct CidrTrieV6<V> {
    nodes: Vec<NodeV6>,
    values: Vec<V>,
    len: usize,
}

impl<V> Default for CidrTrieV6<V> {
    fn default() -> Self { Self::new() }
}

impl<V> CidrTrieV6<V> {
    pub fn new() -> Self { Self::with_capacity(1, 0) }
    pub fn with_capacity(node_cap: usize, val_cap: usize) -> Self {
        let mut nodes = Vec::with_capacity(node_cap.max(1));
        nodes.push(NodeV6::new(0, 0, NONE));
        Self { nodes, values: Vec::with_capacity(val_cap), len: 0 }
    }
    #[inline] pub fn len(&self) -> usize { self.len }
    #[inline] pub fn is_empty(&self) -> bool { self.len == 0 }
    #[inline] pub fn node_count(&self) -> usize { self.nodes.len() }

    pub fn clear(&mut self) {
        self.nodes.clear();
        self.nodes.push(NodeV6::new(0, 0, NONE));
        self.values.clear();
        self.len = 0;
    }

    /// Inserts `(ip, prefix_len)` where `ip = u128::from_be_bytes(octets)`.
    pub fn insert(&mut self, ip: u128, prefix_len: u8, v: V) {
        self.insert_with(ip, prefix_len, v, |slot, nv| *slot = nv);
    }

    /// Inserts `(ip, prefix_len)`, merging duplicate prefixes via `on_dup`.
    pub(crate) fn insert_with<F: FnOnce(&mut V, V)>(&mut self, ip: u128, prefix_len: u8, v: V, on_dup: F) {
        let plen = prefix_len.min(128);
        let net = ip & mask_v6(plen);
        if plen == 0 { self.set_node_val(0, v, on_dup); return; }
        let mut cur = 0usize;
        loop {
            let cur_len = self.nodes[cur].prefix_len;
            let bit = bit_at_v6(net, cur_len);
            let child_idx = self.nodes[cur].children[bit];
            if child_idx == NONE {
                let val_idx = self.push_val(v);
                let leaf = self.alloc_node(net, plen, val_idx);
                self.nodes[cur].children[bit] = leaf;
                return;
            }
            let c = child_idx as usize;
            let (c_prefix, c_len) = (self.nodes[c].prefix, self.nodes[c].prefix_len);
            let common = common_prefix_v6(net, c_prefix, plen.min(c_len));
            if common == c_len {
                if plen == c_len { self.set_node_val(c, v, on_dup); return; }
                cur = c;
                continue;
            }
            if common == plen {
                let val_idx = self.push_val(v);
                let mid = self.alloc_node(net, plen, val_idx);
                self.nodes[mid as usize].children[bit_at_v6(c_prefix, plen)] = child_idx;
                self.nodes[cur].children[bit] = mid;
                return;
            }
            let branch = self.alloc_node(net & mask_v6(common), common, NONE);
            let val_idx = self.push_val(v);
            let leaf = self.alloc_node(net, plen, val_idx);
            self.nodes[branch as usize].children[bit_at_v6(c_prefix, common)] = child_idx;
            self.nodes[branch as usize].children[bit_at_v6(net, common)] = leaf;
            self.nodes[cur].children[bit] = branch;
            return;
        }
    }

    #[inline]
    pub fn insert_octets(&mut self, ip: [u8; 16], prefix_len: u8, v: V) {
        self.insert(u128::from_be_bytes(ip), prefix_len, v);
    }

    /// O(128) worst-case longest-prefix match with zero heap allocations.
    #[inline]
    pub fn longest_prefix_match(&self, ip: u128) -> Option<&V> {
        let mut cur = 0usize;
        let mut best = self.nodes[0].val_idx;
        loop {
            let node = &self.nodes[cur];
            if node.prefix_len >= 128 { break; }
            let child_idx = node.children[bit_at_v6(ip, node.prefix_len)];
            if child_idx == NONE { break; }
            let child = &self.nodes[child_idx as usize];
            if (ip ^ child.prefix) & mask_v6(child.prefix_len) != 0 { break; }
            cur = child_idx as usize;
            if child.val_idx != NONE { best = child.val_idx; }
        }
        if best == NONE { None } else { Some(&self.values[best as usize]) }
    }

    #[inline]
    pub fn match_octets(&self, ip: [u8; 16]) -> Option<&V> {
        self.longest_prefix_match(u128::from_be_bytes(ip))
    }

    fn set_node_val<F: FnOnce(&mut V, V)>(&mut self, node_idx: usize, v: V, on_dup: F) {
        let slot = self.nodes[node_idx].val_idx;
        if slot == NONE {
            let new_idx = self.push_val(v);
            self.nodes[node_idx].val_idx = new_idx;
        } else {
            on_dup(&mut self.values[slot as usize], v);
        }
    }

    #[inline]
    fn push_val(&mut self, v: V) -> u32 {
        assert!(self.values.len() < u32::MAX as usize, "cidr_v6 values full");
        let idx = self.values.len() as u32;
        self.values.push(v);
        self.len += 1;
        idx
    }

    #[inline]
    fn alloc_node(&mut self, prefix: u128, prefix_len: u8, val_idx: u32) -> u32 {
        assert!(self.nodes.len() < u32::MAX as usize, "cidr_v6 nodes full");
        let idx = self.nodes.len() as u32;
        self.nodes.push(NodeV6::new(prefix, prefix_len, val_idx));
        idx
    }
}
