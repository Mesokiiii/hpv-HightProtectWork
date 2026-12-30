//! Robin-Hood backward-shift deletion and TTL flow eviction for `NatTable`.

use super::flow::{FlowEntry, FlowKey};
use super::table::NatTable;

impl<const CAP: usize> NatTable<CAP> {
    #[inline(always)]
    fn free_port_idx(&mut self, pidx: u16) {
        self.port_to_slot[pidx as usize] = 0;
        debug_assert!(self.recycled_len < CAP);
        self.recycled_ports[self.recycled_tail] = pidx;
        self.recycled_tail = (self.recycled_tail + 1) & (CAP - 1);
        self.recycled_len += 1;
    }

    /// Remove the occupied slot at `idx` using Robin-Hood backward-shift deletion.
    pub(crate) fn remove_at(&mut self, mut idx: usize) -> FlowEntry {
        debug_assert!(self.slots[idx].occupied);
        let removed = self.slots[idx].entry;
        let pidx = removed.nat_port.wrapping_sub(self.port_base);
        self.free_port_idx(pidx);
        self.len -= 1;

        let mask = CAP - 1;
        loop {
            let next = (idx + 1) & mask;
            if !self.slots[next].occupied || self.slots[next].psl == 0 {
                self.slots[idx].occupied = false;
                break;
            }
            self.slots[idx] = self.slots[next];
            self.slots[idx].psl -= 1;
            let moved_pidx =
                self.slots[idx].entry.nat_port.wrapping_sub(self.port_base) as usize;
            self.port_to_slot[moved_pidx] = (idx + 1) as u16;
            idx = next;
        }
        removed
    }

    /// Remove a specific flow by 5-tuple, returning its entry if present.
    pub fn remove(&mut self, key: &FlowKey) -> Option<FlowEntry> {
        let hash = key.hash_u64_seeded(self.hash_seed);
        let mask = CAP - 1;
        let mut idx = (hash as usize) & mask;
        let mut psl: u16 = 0;
        while (psl as usize) < CAP {
            let slot = &self.slots[idx];
            if !slot.occupied || slot.psl < psl {
                return None;
            }
            if slot.hash == hash && slot.entry.key == *key {
                return Some(self.remove_at(idx));
            }
            idx = (idx + 1) & mask;
            psl += 1;
        }
        None
    }

    /// Remove a flow directly by its translated NAT port in O(1) lookup time.
    pub fn remove_by_nat_port(&mut self, nat_port: u16) -> Option<FlowEntry> {
        let pidx = nat_port.wrapping_sub(self.port_base) as usize;
        if pidx >= CAP {
            return None;
        }
        let slot_plus_one = self.port_to_slot[pidx];
        if slot_plus_one == 0 {
            return None;
        }
        Some(self.remove_at((slot_plus_one - 1) as usize))
    }

    /// Sweep all slots and evict flows idle for at least `ttl_ms`. Returns eviction count.
    pub fn evict_expired(&mut self, now_ms: u64, ttl_ms: u64) -> usize {
        if self.len == 0 {
            return 0;
        }
        let mut evicted = 0usize;
        let mut i = 0usize;
        while i < CAP {
            while self.slots[i].occupied
                && now_ms.saturating_sub(self.slots[i].entry.last_seen_ms) >= ttl_ms
            {
                self.remove_at(i);
                evicted += 1;
            }
            i += 1;
        }
        evicted
    }

    /// Clear all active flows and reset ephemeral port allocation in O(CAP).
    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            slot.occupied = false;
        }
        self.port_to_slot.fill(0);
        self.recycled_head = 0;
        self.recycled_tail = 0;
        self.recycled_len = 0;
        self.next_fresh_port = 0;
        self.len = 0;
    }

    /// Diagnostics helper: maximum probe sequence length across all active slots.
    pub fn max_psl(&self) -> u16 {
        let mut best = 0u16;
        for slot in &self.slots {
            if slot.occupied && slot.psl > best {
                best = slot.psl;
            }
        }
        best
    }
}
