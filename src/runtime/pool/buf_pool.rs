//! O(1) pre-allocated `BufferPool<const N: usize>` with an intrusive freelist.

pub use super::packet_buf::{PacketBuf, INVALID_BUF_IDX, PACKET_BUF_CAP};

/// O(1) pre-allocated pool of `N` cache-line-aligned [`PacketBuf`]s using an intrusive freelist.
///
/// Backing memory is allocated once in [`BufferPool::new`]. Hot-path `alloc`, `free`, `get`,
/// and `get_mut` perform zero heap allocations and store freelist links directly inside
/// vacant packet buffers, guarded by a compact allocation bitset against double-free bugs.
pub struct BufferPool<const N: usize> {
    slots: Box<[PacketBuf]>,
    used_bits: Box<[u64]>,
    free_head: u32,
    free_count: usize,
}

impl<const N: usize> BufferPool<N> {
    /// Pre-allocates `N` cache-aligned packet buffers and builds the intrusive freelist.
    pub fn new() -> Self {
        assert!(N < (INVALID_BUF_IDX as usize), "BufferPool N exceeds u32::MAX - 1");
        let mut vec = Vec::with_capacity(N);
        for i in 0..N {
            let mut buf = PacketBuf::new();
            let next = if i + 1 < N { (i + 1) as u32 } else { INVALID_BUF_IDX };
            buf.data[..4].copy_from_slice(&next.to_ne_bytes());
            vec.push(buf);
        }
        let words = N.div_ceil(64);
        Self {
            slots: vec.into_boxed_slice(),
            used_bits: vec![0u64; words].into_boxed_slice(),
            free_head: if N > 0 { 0 } else { INVALID_BUF_IDX },
            free_count: N,
        }
    }

    /// Pops one buffer index in O(1) from the intrusive freelist. Returns `None` if exhausted.
    #[inline]
    pub fn alloc(&mut self) -> Option<u32> {
        let idx = self.free_head;
        if idx == INVALID_BUF_IDX {
            return None;
        }
        let slot = &mut self.slots[idx as usize];
        self.free_head = u32::from_ne_bytes([slot.data[0], slot.data[1], slot.data[2], slot.data[3]]);
        slot.data[..4].fill(0);
        slot.len = 0;
        self.used_bits[(idx as usize) >> 6] |= 1u64 << (idx & 63);
        self.free_count -= 1;
        Some(idx)
    }

    /// Allocates a buffer and copies `src` into it in one O(1) call.
    /// Returns `None` if `src.len() > PACKET_BUF_CAP` or the pool is exhausted.
    #[inline]
    pub fn alloc_with_slice(&mut self, src: &[u8]) -> Option<u32> {
        if src.len() > PACKET_BUF_CAP {
            return None;
        }
        let idx = self.alloc()?;
        self.slots[idx as usize].copy_from_slice(src);
        Some(idx)
    }

    /// Returns `idx` to the intrusive freelist in O(1). Rejects OOB or double-free indices.
    #[inline]
    pub fn free(&mut self, idx: u32) -> bool {
        if (idx as usize) >= N {
            return false;
        }
        let word = (idx as usize) >> 6;
        let mask = 1u64 << (idx & 63);
        if (self.used_bits[word] & mask) == 0 {
            return false;
        }
        self.used_bits[word] &= !mask;
        let slot = &mut self.slots[idx as usize];
        slot.clear();
        slot.data[..4].copy_from_slice(&self.free_head.to_ne_bytes());
        self.free_head = idx;
        self.free_count += 1;
        true
    }

    /// Returns `true` if `idx` is in bounds and currently allocated.
    #[inline]
    pub fn is_allocated(&self, idx: u32) -> bool {
        if (idx as usize) >= N {
            return false;
        }
        (self.used_bits[(idx as usize) >> 6] & (1u64 << (idx & 63))) != 0
    }

    /// Borrows an allocated [`PacketBuf`] by index in O(1).
    #[inline]
    pub fn get(&self, idx: u32) -> Option<&PacketBuf> {
        if self.is_allocated(idx) {
            Some(&self.slots[idx as usize])
        } else {
            None
        }
    }

    /// Mutably borrows an allocated [`PacketBuf`] by index in O(1).
    #[inline]
    pub fn get_mut(&mut self, idx: u32) -> Option<&mut PacketBuf> {
        if self.is_allocated(idx) {
            Some(&mut self.slots[idx as usize])
        } else {
            None
        }
    }

    /// Total fixed buffer capacity `N`.
    #[inline]
    pub const fn capacity(&self) -> usize { N }

    /// Number of currently free buffers available for allocation.
    #[inline]
    pub fn available(&self) -> usize { self.free_count }

    /// Number of currently allocated buffers.
    #[inline]
    pub fn in_use(&self) -> usize { N - self.free_count }
}

impl<const N: usize> Default for BufferPool<N> {
    fn default() -> Self {
        Self::new()
    }
}
