//! O(1), branchless, cache-aligned 64-bit sliding anti-replay window.
//!
//! Bit 0 of `bitmap` tracks `highest_seq`; bit `k` (`0 <= k < 64`) tracks
//! `highest_seq - k`. Separates read-only [`ReplayWindow::check`] (run before AEAD)
//! from mutating [`ReplayWindow::commit`] (run ONLY after both AEAD tags verify)
//! so spoofed frames can never advance or poison the receiver window.

/// Cache-aligned 64-packet sliding anti-replay window with O(1) branchless bit ops.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayWindow {
    highest_seq: u64,
    bitmap: u64,
}

impl ReplayWindow {
    /// Creates an empty anti-replay window ready to accept any initial sequence number.
    #[inline]
    pub const fn new() -> Self {
        Self {
            highest_seq: 0,
            bitmap: 0,
        }
    }

    /// Resets the window to empty (invoked upon committing an RX epoch ratchet).
    #[inline]
    pub fn reset(&mut self) {
        self.highest_seq = 0;
        self.bitmap = 0;
    }

    /// Returns the highest authenticated sequence number observed in this epoch.
    #[inline]
    pub const fn highest_seq(&self) -> u64 {
        self.highest_seq
    }

    /// Returns the raw 64-bit seen-packet bitmap (bit 0 = `highest_seq`).
    #[inline]
    pub const fn bitmap(&self) -> u64 {
        self.bitmap
    }

    /// O(1) branchless check returning `true` if `seq` is fresh (newer than `highest_seq`
    /// or unseen within the 64-packet sliding window), `false` if duplicate or too old.
    #[inline]
    pub const fn check(&self, seq: u64) -> bool {
        let is_newer = seq > self.highest_seq;
        let diff = self.highest_seq.wrapping_sub(seq);
        let in_window = diff < 64;
        let bit_seen = (self.bitmap >> (diff & 63)) & 1;
        is_newer | (in_window & (bit_seen == 0))
    }

    /// O(1) branchless update marking `seq` as seen.
    ///
    /// MUST only be invoked AFTER full cascaded AEAD authentication succeeds.
    #[inline]
    pub fn commit(&mut self, seq: u64) {
        let is_newer = (seq > self.highest_seq) as u64;
        let shift = seq.wrapping_sub(self.highest_seq);
        let shift_in_range = ((shift < 64) as u64).wrapping_neg();
        let shifted = (self.bitmap << (shift & 63)) & shift_in_range;
        let new_bm_newer = shifted | 1u64;

        let diff = self.highest_seq.wrapping_sub(seq);
        let in_window = ((diff < 64) as u64).wrapping_neg();
        let new_bm_older = self.bitmap | ((1u64 << (diff & 63)) & in_window);

        let mask = is_newer.wrapping_neg();
        self.bitmap = (new_bm_newer & mask) | (new_bm_older & !mask);
        self.highest_seq = (seq & mask) | (self.highest_seq & !mask);
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}
