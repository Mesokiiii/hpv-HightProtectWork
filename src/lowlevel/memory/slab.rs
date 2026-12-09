//! O(1) fixed-capacity slab allocator backed by an intrusive freelist (zero heap allocation).

const FREE_END: u32 = u32::MAX;

enum Slot<T> {
    Occupied(T),
    Vacant(u32),
}

/// Fixed-capacity O(1) slab with intrusive freelist indexing.
pub struct FixedSlab<T, const N: usize> {
    slots: [Slot<T>; N],
    free_head: u32,
    len: usize,
}

impl<T, const N: usize> FixedSlab<T, N> {
    /// Creates an empty `FixedSlab` with capacity `N` (`N < u32::MAX`).
    pub fn new() -> Self {
        const {
            assert!(N < u32::MAX as usize, "FixedSlab capacity must be < u32::MAX");
        }
        let slots = core::array::from_fn(|i| {
            let next = if i + 1 < N { (i + 1) as u32 } else { FREE_END };
            Slot::Vacant(next)
        });
        Self {
            slots,
            free_head: if N == 0 { FREE_END } else { 0 },
            len: 0,
        }
    }

    /// Inserts `value` in O(1) time, returning its slot index or `None` if full.
    #[inline]
    pub fn insert(&mut self, value: T) -> Option<u32> {
        let idx = self.free_head;
        if idx == FREE_END {
            return None;
        }
        let prev = core::mem::replace(&mut self.slots[idx as usize], Slot::Occupied(value));
        match prev {
            Slot::Vacant(next) => self.free_head = next,
            Slot::Occupied(_) => unreachable!("corrupted freelist in FixedSlab"),
        }
        self.len += 1;
        Some(idx)
    }

    /// Returns a shared reference to the item at `idx` in O(1) time, or `None` if vacant/OOB.
    #[inline]
    pub fn get(&self, idx: u32) -> Option<&T> {
        match self.slots.get(idx as usize) {
            Some(Slot::Occupied(v)) => Some(v),
            _ => None,
        }
    }

    /// Returns a mutable reference to the item at `idx` in O(1) time, or `None` if vacant/OOB.
    #[inline]
    pub fn get_mut(&mut self, idx: u32) -> Option<&mut T> {
        match self.slots.get_mut(idx as usize) {
            Some(Slot::Occupied(v)) => Some(v),
            _ => None,
        }
    }

    /// Removes and returns the item at `idx` in O(1) time, or `None` if vacant/OOB.
    #[inline]
    pub fn remove(&mut self, idx: u32) -> Option<T> {
        let slot = self.slots.get_mut(idx as usize)?;
        if !matches!(slot, Slot::Occupied(_)) {
            return None;
        }
        let prev = core::mem::replace(slot, Slot::Vacant(self.free_head));
        self.free_head = idx;
        self.len -= 1;
        match prev {
            Slot::Occupied(v) => Some(v),
            Slot::Vacant(_) => unreachable!(),
        }
    }

    /// Number of currently occupied slots.
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Fixed maximum capacity `N`.
    #[inline(always)]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns `true` if no slots are occupied.
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if all `N` slots are occupied.
    #[inline(always)]
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Drops all occupied entries and resets the freelist to canonical order.
    pub fn clear(&mut self) {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            let next = if i + 1 < N { (i + 1) as u32 } else { FREE_END };
            *slot = Slot::Vacant(next);
        }
        self.free_head = if N == 0 { FREE_END } else { 0 };
        self.len = 0;
    }

    /// Iterates over `(index, &T)` for all occupied slots.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &T)> {
        self.slots.iter().enumerate().filter_map(|(i, s)| match s {
            Slot::Occupied(v) => Some((i as u32, v)),
            Slot::Vacant(_) => None,
        })
    }
}

impl<T, const N: usize> Default for FixedSlab<T, N> {
    fn default() -> Self {
        Self::new()
    }
}
