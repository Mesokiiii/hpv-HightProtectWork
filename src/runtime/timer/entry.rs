//! Intrusive generational timer-node slab backing the O(1) timing wheel.

pub(crate) const NONE_IDX: u32 = u32::MAX;

/// A single timer slot stored inside the timing wheel's flat arena.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TimerNode {
    pub(crate) deadline_ms: u64,
    pub(crate) token: u64,
    pub(crate) seq: u64,
    pub(crate) prev: u32,
    pub(crate) next: u32,
    pub(crate) gen: u32,
    pub(crate) bucket: u8,
    pub(crate) active: bool,
}

impl TimerNode {
    #[inline]
    const fn vacant(next_free: u32) -> Self {
        Self {
            deadline_ms: 0,
            token: 0,
            seq: 0,
            prev: NONE_IDX,
            next: next_free,
            gen: 1,
            bucket: 0,
            active: false,
        }
    }
}

/// Doubly-linked head/tail indices for one timing-wheel bucket.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BucketList {
    pub(crate) head: u32,
    pub(crate) tail: u32,
}

impl BucketList {
    pub(crate) const EMPTY: Self = Self {
        head: NONE_IDX,
        tail: NONE_IDX,
    };
}

/// Pre-allocated arena of `TimerNode`s with O(1) intrusive freelist and generational IDs.
pub(crate) struct TimerSlab {
    pub(crate) nodes: Vec<TimerNode>,
    free_head: u32,
    active_count: usize,
}

impl TimerSlab {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        let mut nodes = Vec::with_capacity(cap);
        for i in 0..cap {
            let next = if i + 1 < cap { (i + 1) as u32 } else { NONE_IDX };
            nodes.push(TimerNode::vacant(next));
        }
        let free_head = if cap > 0 { 0 } else { NONE_IDX };
        Self {
            nodes,
            free_head,
            active_count: 0,
        }
    }

    #[inline]
    pub(crate) fn active_count(&self) -> usize {
        self.active_count
    }

    /// Allocates a node in O(1), only growing the backing slab if exhausted.
    #[inline]
    pub(crate) fn alloc(
        &mut self,
        deadline_ms: u64,
        token: u64,
        seq: u64,
        bucket: u8,
    ) -> (u32, u64) {
        let idx = if self.free_head != NONE_IDX {
            let idx = self.free_head;
            self.free_head = self.nodes[idx as usize].next;
            idx
        } else {
            assert!(
                self.nodes.len() < NONE_IDX as usize,
                "TimerSlab exceeded maximum capacity (u32::MAX - 1)"
            );
            let idx = self.nodes.len() as u32;
            self.nodes.push(TimerNode::vacant(NONE_IDX));
            idx
        };
        let node = &mut self.nodes[idx as usize];
        node.deadline_ms = deadline_ms;
        node.token = token;
        node.seq = seq;
        node.prev = NONE_IDX;
        node.next = NONE_IDX;
        node.bucket = bucket;
        node.active = true;
        self.active_count += 1;
        let id = ((node.gen as u64) << 32) | (idx as u64);
        (idx, id)
    }

    /// Validates a packed timer ID `(gen << 32) | idx` and returns its slot index.
    #[inline]
    pub(crate) fn resolve(&self, id: u64) -> Option<u32> {
        let idx = (id & 0xFFFF_FFFF) as u32;
        let gen = (id >> 32) as u32;
        let node = self.nodes.get(idx as usize)?;
        if node.active && node.gen == gen {
            Some(idx)
        } else {
            None
        }
    }

    /// Releases a previously unlinked node back onto the O(1) freelist and bumps generation.
    #[inline]
    pub(crate) fn free(&mut self, idx: u32) {
        let node = &mut self.nodes[idx as usize];
        node.active = false;
        node.gen = node.gen.wrapping_add(1);
        if node.gen == 0 {
            node.gen = 1;
        }
        node.prev = NONE_IDX;
        node.next = self.free_head;
        self.free_head = idx;
        self.active_count -= 1;
    }
}
