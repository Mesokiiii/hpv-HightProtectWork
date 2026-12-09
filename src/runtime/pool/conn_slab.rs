//! O(1) connection table with generational handles preventing ABA / use-after-free bugs.

pub use super::handle::ConnHandle;
use super::handle::NONE_IDX;

enum SlotState<T> {
    Occupied(T),
    Vacant { next_free: u32 },
}

struct ConnSlot<T> {
    gen: u32,
    state: SlotState<T>,
}

/// Pre-allocated O(1) connection slab table with generational handle validation.
///
/// Replaces global-mutex `std::map` connection scans with direct O(1) array indexing
/// and ABA-safe slot recycling.
pub struct ConnTable<T, const N: usize> {
    slots: Box<[ConnSlot<T>]>,
    free_head: u32,
    len: usize,
}

impl<T, const N: usize> ConnTable<T, N> {
    /// Pre-allocates `N` vacant connection slots linked into an O(1) freelist.
    pub fn new() -> Self {
        assert!(N < (NONE_IDX as usize), "ConnTable N exceeds u32::MAX - 1");
        let mut vec = Vec::with_capacity(N);
        for i in 0..N {
            let next_free = if i + 1 < N { (i + 1) as u32 } else { NONE_IDX };
            vec.push(ConnSlot {
                gen: 1,
                state: SlotState::Vacant { next_free },
            });
        }
        Self {
            slots: vec.into_boxed_slice(),
            free_head: if N > 0 { 0 } else { NONE_IDX },
            len: 0,
        }
    }

    /// Inserts `value` in O(1), returning its generational [`ConnHandle`], or `None` if full.
    #[inline]
    pub fn insert(&mut self, value: T) -> Option<ConnHandle> {
        let idx = self.free_head;
        if idx == NONE_IDX {
            return None;
        }
        let slot = &mut self.slots[idx as usize];
        let next_free = match slot.state {
            SlotState::Vacant { next_free } => next_free,
            SlotState::Occupied(_) => return None,
        };
        slot.state = SlotState::Occupied(value);
        self.free_head = next_free;
        self.len += 1;
        Some(ConnHandle::new(idx, slot.gen))
    }

    /// Removes the connection matching `handle` in O(1), advancing its slot generation.
    #[inline]
    pub fn remove(&mut self, handle: ConnHandle) -> Option<T> {
        let slot = self.slots.get_mut(handle.index as usize)?;
        if slot.gen != handle.gen || !matches!(slot.state, SlotState::Occupied(_)) {
            return None;
        }
        let prev = core::mem::replace(
            &mut slot.state,
            SlotState::Vacant { next_free: self.free_head },
        );
        slot.gen = slot.gen.wrapping_add(1);
        if slot.gen == 0 {
            slot.gen = 1;
        }
        self.free_head = handle.index;
        self.len -= 1;
        match prev {
            SlotState::Occupied(val) => Some(val),
            SlotState::Vacant { .. } => None,
        }
    }

    /// Looks up a live connection by generational handle in O(1).
    #[inline]
    pub fn get(&self, handle: ConnHandle) -> Option<&T> {
        let slot = self.slots.get(handle.index as usize)?;
        if slot.gen != handle.gen {
            return None;
        }
        match &slot.state {
            SlotState::Occupied(val) => Some(val),
            SlotState::Vacant { .. } => None,
        }
    }

    /// Mutably looks up a live connection by generational handle in O(1).
    #[inline]
    pub fn get_mut(&mut self, handle: ConnHandle) -> Option<&mut T> {
        let slot = self.slots.get_mut(handle.index as usize)?;
        if slot.gen != handle.gen {
            return None;
        }
        match &mut slot.state {
            SlotState::Occupied(val) => Some(val),
            SlotState::Vacant { .. } => None,
        }
    }

    /// Returns `true` if `handle` refers to a live slot with matching generation.
    #[inline]
    pub fn contains(&self, handle: ConnHandle) -> bool { self.get(handle).is_some() }

    #[inline]
    pub fn len(&self) -> usize { self.len }
    #[inline]
    pub fn is_empty(&self) -> bool { self.len == 0 }
    #[inline]
    pub const fn capacity(&self) -> usize { N }

    /// Iterates over all live `(ConnHandle, &T)` entries.
    pub fn iter(&self) -> impl Iterator<Item = (ConnHandle, &T)> {
        self.slots.iter().enumerate().filter_map(|(i, slot)| match &slot.state {
            SlotState::Occupied(val) => Some((ConnHandle::new(i as u32, slot.gen), val)),
            SlotState::Vacant { .. } => None,
        })
    }

    /// Mutably iterates over all live `(ConnHandle, &mut T)` entries.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (ConnHandle, &mut T)> {
        self.slots.iter_mut().enumerate().filter_map(|(i, slot)| {
            let gen = slot.gen;
            match &mut slot.state {
                SlotState::Occupied(val) => Some((ConnHandle::new(i as u32, gen), val)),
                SlotState::Vacant { .. } => None,
            }
        })
    }
}

impl<T, const N: usize> Default for ConnTable<T, N> {
    fn default() -> Self {
        Self::new()
    }
}
