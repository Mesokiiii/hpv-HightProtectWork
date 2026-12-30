//! Contiguous node arena and O(1) ASCII root jump table for `DomainTrie`.

use super::domain_node::{ascii_lower, DomainNode, NONE};

const MAX_DOMAIN_NODES: usize = 16 * 1024 * 1024;

/// Flat arena storing `DomainNode`s with a 128-entry root table for ASCII bytes.
#[derive(Clone, Debug)]
pub(crate) struct DomainArena {
    root_ascii: [u32; 128],
    root_other: u32,
    pub(crate) nodes: Vec<DomainNode>,
}

impl DomainArena {
    pub(crate) fn with_capacity(node_cap: usize) -> Self {
        Self {
            root_ascii: [NONE; 128],
            root_other: NONE,
            nodes: Vec::with_capacity(node_cap),
        }
    }

    #[inline]
    pub(crate) fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub(crate) fn clear(&mut self) {
        self.root_ascii = [NONE; 128];
        self.root_other = NONE;
        self.nodes.clear();
    }

    /// Inserts `bytes` in reverse byte order (lowercased) and returns final node index.
    pub(crate) fn insert_reversed_path(&mut self, bytes: &[u8]) -> u32 {
        let mut i = bytes.len() - 1;
        let mut cur = self.get_or_insert_root(ascii_lower(bytes[i]));
        while i > 0 {
            i -= 1;
            cur = self.get_or_insert_child(cur, ascii_lower(bytes[i]));
        }
        cur
    }

    #[inline]
    pub(crate) fn find_root(&self, b: u8) -> u32 {
        if b < 128 {
            return self.root_ascii[b as usize];
        }
        self.find_sibling(self.root_other, b)
    }

    #[inline]
    pub(crate) fn find_child(&self, parent: u32, b: u8) -> u32 {
        self.find_sibling(self.nodes[parent as usize].first_child, b)
    }

    #[inline]
    fn find_sibling(&self, mut cur: u32, b: u8) -> u32 {
        while cur != NONE {
            let node = &self.nodes[cur as usize];
            if node.key == b {
                return cur;
            }
            cur = node.next_sibling;
        }
        NONE
    }

    fn get_or_insert_root(&mut self, b: u8) -> u32 {
        if b < 128 {
            let idx = self.root_ascii[b as usize];
            if idx != NONE {
                return idx;
            }
            let new_idx = self.alloc_node(b);
            self.root_ascii[b as usize] = new_idx;
            return new_idx;
        }
        let existing = self.find_sibling(self.root_other, b);
        if existing != NONE {
            return existing;
        }
        let new_idx = self.alloc_node(b);
        self.nodes[new_idx as usize].next_sibling = self.root_other;
        self.root_other = new_idx;
        new_idx
    }

    fn get_or_insert_child(&mut self, parent: u32, b: u8) -> u32 {
        let existing = self.find_child(parent, b);
        if existing != NONE {
            return existing;
        }
        let new_idx = self.alloc_node(b);
        let head = self.nodes[parent as usize].first_child;
        self.nodes[new_idx as usize].next_sibling = head;
        self.nodes[parent as usize].first_child = new_idx;
        new_idx
    }

    #[inline]
    fn alloc_node(&mut self, key: u8) -> u32 {
        assert!(self.nodes.len() < MAX_DOMAIN_NODES && self.nodes.len() < u32::MAX as usize, "domain node arena full");
        let idx = self.nodes.len() as u32;
        self.nodes.push(DomainNode::new(key));
        idx
    }
}
