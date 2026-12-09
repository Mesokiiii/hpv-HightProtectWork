//! Rekey epoch policy and monotonic sequence tracking.
//!
//! Enforces strict packet-count and wall-clock limits per cryptographic epoch to bound
//! data encrypted under any single key pair and guarantee rapid forward secrecy.

use crate::crypto::envelope::EnvelopeError;

/// Maximum number of packets permitted under a single epoch key before mandatory rekey.
pub const MAX_PACKETS_PER_EPOCH: u64 = 65_536;

/// Maximum wall-clock lifetime (in seconds) of a single epoch key before mandatory rekey.
pub const MAX_SECS_PER_EPOCH: u64 = 300;

/// Returns `true` when either packet volume or elapsed epoch duration requires a rekey.
#[inline]
pub const fn should_rekey(packets_sent: u64, elapsed_secs: u64) -> bool {
    packets_sent >= MAX_PACKETS_PER_EPOCH || elapsed_secs >= MAX_SECS_PER_EPOCH
}

/// Tracks the active epoch index, monotonic TX sequence counter, and epoch creation timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochTracker {
    epoch: u64,
    next_seq: u64,
    started_at_secs: u64,
}

impl EpochTracker {
    /// Initializes a tracker at `epoch` starting at monotonic timestamp `now_secs`.
    #[inline]
    pub const fn new(epoch: u64, now_secs: u64) -> Self {
        Self {
            epoch,
            next_seq: 0,
            started_at_secs: now_secs,
        }
    }

    /// Returns the active epoch number.
    #[inline]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns how many packets have been issued in the current epoch.
    #[inline]
    pub const fn packets_sent(&self) -> u64 {
        self.next_seq
    }

    /// Returns elapsed seconds since this epoch began (saturating at 0).
    #[inline]
    pub const fn elapsed_secs(&self, now_secs: u64) -> u64 {
        now_secs.saturating_sub(self.started_at_secs)
    }

    /// Returns `true` if rekeying is required according to packet or time limits.
    #[inline]
    pub const fn needs_rekey(&self, now_secs: u64) -> bool {
        should_rekey(self.next_seq, self.elapsed_secs(now_secs))
    }

    /// Allocates the next monotonic sequence number for this epoch.
    ///
    /// Fails with [`EnvelopeError::SequenceExhausted`] once `MAX_PACKETS_PER_EPOCH` is reached,
    /// forcing callers to execute a forward-secret ratchet rekey.
    #[inline]
    pub fn next_seq(&mut self) -> Result<u64, EnvelopeError> {
        if self.next_seq >= MAX_PACKETS_PER_EPOCH {
            return Err(EnvelopeError::SequenceExhausted);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        Ok(seq)
    }

    /// Advances the tracker to the next epoch, resetting the packet counter to 0.
    #[inline]
    pub fn advance(&mut self, now_secs: u64) -> u64 {
        self.epoch = self.epoch.wrapping_add(1);
        self.next_seq = 0;
        self.started_at_secs = now_secs;
        self.epoch
    }
}
