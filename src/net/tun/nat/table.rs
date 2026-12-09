//! O(1) fixed-size Robin-Hood NAT table core layout, constructors, and port allocator.

use std::alloc::{alloc_zeroed, handle_alloc_error, Layout};

use super::flow::NatSlot;
use crate::net::tun::TunError;

/// Fixed-capacity open-addressing Robin-Hood NAT table (`CAP` power-of-2, `2..=32768`).
///
/// Zero heap allocations occur on the packet hot path. Forward 5-tuple lookup uses
/// Robin-Hood probing; reverse `nat_port` lookup is an O(1) 2-array-index fetch.
pub struct NatTable<const CAP: usize> {
    pub(crate) slots: [NatSlot; CAP],
    /// Direct map: `port_idx -> slot_idx + 1` (`0` = unassigned).
    pub(crate) port_to_slot: [u16; CAP],
    /// LIFO stack of freed ephemeral port indices for O(1) reuse.
    pub(crate) recycled_ports: [u16; CAP],
    pub(crate) recycled_len: usize,
    pub(crate) next_fresh_port: u16,
    pub(crate) len: usize,
    pub(crate) port_base: u16,
}

impl<const CAP: usize> NatTable<CAP> {
    /// Maximum occupancy before rejecting new flows (75% load factor keeps PSL tiny).
    #[inline(always)]
    pub const fn max_entries() -> usize {
        let cap75 = (CAP * 3) / 4;
        if cap75 == 0 { 1 } else { cap75 }
    }

    #[inline(always)]
    const fn assert_valid_params(port_base: u16) {
        assert!(CAP.is_power_of_two() && CAP >= 2 && CAP <= 32768);
        assert!((port_base as usize) + CAP <= (u16::MAX as usize) + 1);
    }

    /// Construct inline on the stack (ideal for small `CAP` in unit tests).
    pub fn new(port_base: u16) -> Self {
        Self::assert_valid_params(port_base);
        Self {
            slots: [NatSlot::EMPTY; CAP],
            port_to_slot: [0u16; CAP],
            recycled_ports: [0u16; CAP],
            recycled_len: 0,
            next_fresh_port: 0,
            len: 0,
            port_base,
        }
    }

    /// Allocate directly on the heap via `alloc_zeroed` once at startup (zero stack pressure).
    pub fn new_boxed(port_base: u16) -> Box<Self> {
        Self::assert_valid_params(port_base);
        let layout = Layout::new::<Self>();
        // SAFETY: `NatTable` has all-zero valid initial state (`occupied == false`, `0 == empty`).
        let raw = unsafe { alloc_zeroed(layout) as *mut Self };
        if raw.is_null() {
            handle_alloc_error(layout);
        }
        // SAFETY: `raw` is non-null, properly aligned, exclusively owned, and zero-initialized.
        unsafe {
            (*raw).port_base = port_base;
            Box::from_raw(raw)
        }
    }

    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    pub const fn port_base(&self) -> u16 {
        self.port_base
    }

    #[inline(always)]
    pub(crate) fn alloc_port_idx(&mut self) -> Result<u16, TunError> {
        if self.recycled_len > 0 {
            self.recycled_len -= 1;
            Ok(self.recycled_ports[self.recycled_len])
        } else if (self.next_fresh_port as usize) < CAP {
            let pidx = self.next_fresh_port;
            self.next_fresh_port += 1;
            Ok(pidx)
        } else {
            Err(TunError::NatTableFull)
        }
    }
}
