//! Cache-line-aligned fixed packet buffer (`PacketBuf`).

use core::fmt;

use crate::lowlevel::memory::CACHE_LINE_SIZE;

/// Fixed byte capacity of each [`PacketBuf`] (fits 1500-byte MTU + tunnel/crypto headers).
pub const PACKET_BUF_CAP: usize = 2048;

/// Sentinel buffer index representing "no buffer" or an empty intrusive freelist.
pub const INVALID_BUF_IDX: u32 = u32::MAX;

/// Cache-line-aligned fixed packet buffer (64-byte aligned to eliminate false sharing).
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct PacketBuf {
    pub data: [u8; PACKET_BUF_CAP],
    pub len: u16,
}

const _: () = assert!(core::mem::align_of::<PacketBuf>() == CACHE_LINE_SIZE);

impl PacketBuf {
    /// Creates a zeroed empty packet buffer.
    #[inline]
    pub const fn new() -> Self {
        Self {
            data: [0u8; PACKET_BUF_CAP],
            len: 0,
        }
    }

    /// Returns the active packet payload slice `&data[..len]`.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        let end = (self.len as usize).min(PACKET_BUF_CAP);
        &self.data[..end]
    }

    /// Returns a mutable slice over the active packet payload `&mut data[..len]`.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let end = (self.len as usize).min(PACKET_BUF_CAP);
        &mut self.data[..end]
    }

    /// Returns the full underlying 2048-byte array for direct I/O writes.
    #[inline]
    pub fn as_full_mut(&mut self) -> &mut [u8; PACKET_BUF_CAP] {
        &mut self.data
    }

    /// Clamps and sets the active payload length.
    #[inline]
    pub fn set_len(&mut self, len: usize) {
        self.len = len.min(PACKET_BUF_CAP) as u16;
    }

    /// Copies `src` (clamped to `PACKET_BUF_CAP`), updates `len`, and returns bytes copied.
    #[inline]
    pub fn copy_from_slice(&mut self, src: &[u8]) -> usize {
        let n = src.len().min(PACKET_BUF_CAP);
        self.data[..n].copy_from_slice(&src[..n]);
        self.len = n as u16;
        n
    }

    /// Zeroizes active payload bytes and resets the active length to zero.
    #[inline]
    pub fn clear(&mut self) {
        let end = (self.len as usize).min(PACKET_BUF_CAP);
        if end > 0 {
            crate::lowlevel::memory::zeroize_bytes(&mut self.data[..end]);
        }
        self.len = 0;
    }
}

impl Default for PacketBuf {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PacketBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketBuf")
            .field("len", &self.len)
            .field("cap", &PACKET_BUF_CAP)
            .finish()
    }
}
