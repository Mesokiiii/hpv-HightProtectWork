//! O(1) Robin-Hood forward lookup/insert and direct-indexed reverse port lookup.

use core::mem;

use super::flow::{FlowEntry, FlowKey, NatSlot};
use super::table::NatTable;
use crate::net::tun::TunError;

impl<const CAP: usize> NatTable<CAP> {
    /// O(1) lookup by 5-tuple without inserting.
    #[inline]
    pub fn get(&self, key: &FlowKey) -> Option<&FlowEntry> {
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
                return Some(&slot.entry);
            }
            idx = (idx + 1) & mask;
            psl += 1;
        }
        None
    }

    /// True O(1) reverse lookup by translated NAT port via direct array index.
    #[inline(always)]
    pub fn lookup_by_nat_port(&self, nat_port: u16) -> Option<&FlowEntry> {
        let pidx = nat_port.wrapping_sub(self.port_base) as usize;
        if pidx >= CAP {
            return None;
        }
        let slot_plus_one = self.port_to_slot[pidx];
        if slot_plus_one == 0 {
            return None;
        }
        Some(&self.slots[(slot_plus_one - 1) as usize].entry)
    }

    /// Mutable O(1) reverse lookup by translated NAT port.
    #[inline(always)]
    pub fn lookup_by_nat_port_mut(&mut self, nat_port: u16) -> Option<&mut FlowEntry> {
        let pidx = nat_port.wrapping_sub(self.port_base) as usize;
        if pidx >= CAP {
            return None;
        }
        let slot_plus_one = self.port_to_slot[pidx];
        if slot_plus_one == 0 {
            return None;
        }
        Some(&mut self.slots[(slot_plus_one - 1) as usize].entry)
    }

    /// O(1) Robin-Hood lookup-or-insert; returns `(&mut FlowEntry, is_new)`.
    pub fn lookup_or_insert(
        &mut self,
        key: FlowKey,
        now_ms: u64,
        route_action: u8,
    ) -> Result<(&mut FlowEntry, bool), TunError> {
        let hash = key.hash_u64_seeded(self.hash_seed);
        let mask = CAP - 1;
        let mut idx = (hash as usize) & mask;
        let mut psl: u16 = 0;
        while (psl as usize) < CAP {
            let slot = &self.slots[idx];
            if !slot.occupied || slot.psl < psl {
                break;
            }
            if slot.hash == hash && slot.entry.key == key {
                let entry = &mut self.slots[idx].entry;
                entry.last_seen_ms = now_ms;
                return Ok((entry, false));
            }
            idx = (idx + 1) & mask;
            psl += 1;
        }
        if self.len >= Self::max_entries() {
            return Err(TunError::NatTableFull);
        }
        let pidx = self.alloc_port_idx()?;
        let nat_port = self.port_base.wrapping_add(pidx);
        let mut incoming = NatSlot {
            entry: FlowEntry {
                last_seen_ms: now_ms,
                bytes_tx: 0,
                bytes_rx: 0,
                key,
                nat_port,
                route_action,
            },
            hash,
            psl,
            occupied: true,
        };
        let inserted_idx = idx;
        self.len += 1;
        loop {
            if !self.slots[idx].occupied {
                let p = incoming.entry.nat_port.wrapping_sub(self.port_base) as usize;
                self.slots[idx] = incoming;
                self.port_to_slot[p] = (idx + 1) as u16;
                break;
            }
            if self.slots[idx].psl < incoming.psl {
                let p = incoming.entry.nat_port.wrapping_sub(self.port_base) as usize;
                mem::swap(&mut self.slots[idx], &mut incoming);
                self.port_to_slot[p] = (idx + 1) as u16;
            }
            idx = (idx + 1) & mask;
            incoming.psl += 1;
        }
        Ok((&mut self.slots[inserted_idx].entry, true))
    }
}
