//! Generational connection handle (`ConnHandle`) preventing ABA / use-after-free bugs.

/// Sentinel index for empty freelist / invalid handle.
pub(crate) const NONE_IDX: u32 = u32::MAX;

/// Generational handle identifying a live slot in [`super::ConnTable`].
///
/// Whenever a connection slot is removed and reused, its `gen` counter advances
/// so stale handles are rejected in O(1) without locks or scans.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnHandle {
    pub index: u32,
    pub gen: u32,
}

impl ConnHandle {
    /// Sentinel invalid handle (`gen == 0` is never assigned to occupied slots).
    pub const INVALID: Self = Self {
        index: NONE_IDX,
        gen: 0,
    };

    /// Constructs a handle from explicit slot index and generation counter.
    #[inline]
    pub const fn new(index: u32, gen: u32) -> Self {
        Self { index, gen }
    }

    /// Packs `(gen << 32) | index` into a 64-bit IOCP `user_tag` or completion key.
    #[inline]
    pub const fn to_u64(self) -> u64 {
        ((self.gen as u64) << 32) | (self.index as u64)
    }

    /// Unpacks a 64-bit tag produced by [`ConnHandle::to_u64`].
    #[inline]
    pub const fn from_u64(raw: u64) -> Self {
        Self {
            index: (raw & 0xFFFF_FFFF) as u32,
            gen: (raw >> 32) as u32,
        }
    }

    /// Returns `true` if this handle is syntactically non-sentinel.
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.gen != 0 && self.index != NONE_IDX
    }
}
