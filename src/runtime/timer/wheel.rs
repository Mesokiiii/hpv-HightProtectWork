//! O(1) 256-slot hashed timing wheel with zero `BTreeMap` heap churn.

use super::bucket::{drain_bucket, push_back, unlink, WHEEL_MASK};
pub use super::bucket::WHEEL_SLOTS;
use super::entry::{BucketList, TimerSlab, NONE_IDX};

const DEFAULT_SLAB_CAP: usize = 256;

/// Opaque generational timer identifier returned by [`TimingWheel::schedule`].
pub type TimerId = u64;

/// O(1) 256-slot hashed timing wheel backed by an intrusive generational slab.
///
/// - `schedule`: O(1) tail insert into bucket `(deadline_ms & 255)`.
/// - `cancel`: O(1) generational slot lookup + doubly-linked unlink.
/// - `advance`: bounded at 256 buckets per call while preserving chronological firing order.
pub struct TimingWheel {
    buckets: [BucketList; WHEEL_SLOTS],
    slab: TimerSlab,
    current_ms: u64,
    next_seq: u64,
    scratch: Vec<(u64, u64, u64)>,
}

impl TimingWheel {
    /// Creates a timing wheel anchored at `start_ms` with default pre-allocated capacity.
    pub fn new(start_ms: u64) -> Self {
        Self::with_capacity(start_ms, DEFAULT_SLAB_CAP)
    }

    /// Creates a timing wheel anchored at `start_ms` with `initial_cap` pre-allocated timer slots.
    pub fn with_capacity(start_ms: u64, initial_cap: usize) -> Self {
        Self {
            buckets: [BucketList::EMPTY; WHEEL_SLOTS],
            slab: TimerSlab::with_capacity(initial_cap),
            current_ms: start_ms,
            next_seq: 0,
            scratch: Vec::new(),
        }
    }

    /// Returns the wheel's current logical timestamp in milliseconds.
    #[inline]
    pub fn current_ms(&self) -> u64 {
        self.current_ms
    }

    /// Returns the number of active scheduled timers.
    #[inline]
    pub fn len(&self) -> usize {
        self.slab.active_count()
    }

    /// Returns `true` if no timers are currently scheduled.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.slab.active_count() == 0
    }

    /// Schedules `token` to expire after `delay_ms` milliseconds. Returns a cancelable timer ID.
    #[inline]
    pub fn schedule(&mut self, delay_ms: u64, token: u64) -> TimerId {
        let deadline_ms = self.current_ms.saturating_add(delay_ms);
        let bucket = (deadline_ms & WHEEL_MASK) as u8;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let (idx, id) = self.slab.alloc(deadline_ms, token, seq, bucket);
        push_back(&mut self.buckets, &mut self.slab, bucket as usize, idx);
        id
    }

    /// Cancels a scheduled timer in O(1). Returns `false` if already expired, cancelled, or invalid.
    #[inline]
    pub fn cancel(&mut self, id: TimerId) -> bool {
        let Some(idx) = self.slab.resolve(id) else {
            return false;
        };
        let bucket = self.slab.nodes[idx as usize].bucket as usize;
        unlink(&mut self.buckets, &mut self.slab, bucket, idx);
        self.slab.free(idx);
        true
    }

    /// Advances the wheel to `now_ms`, appending all expired tokens in firing order to `expired_out`.
    pub fn advance(&mut self, now_ms: u64, expired_out: &mut Vec<u64>) -> usize {
        if now_ms < self.current_ms {
            return 0;
        }
        let delta = now_ms - self.current_ms;
        if delta <= WHEEL_SLOTS as u64 {
            let cur_b = (self.current_ms & WHEEL_MASK) as usize;
            let mut fired = drain_bucket(
                &mut self.buckets,
                &mut self.slab,
                cur_b,
                self.current_ms,
                expired_out,
            );
            let mut tick = self.current_ms;
            while tick < now_ms {
                tick += 1;
                let b = (tick & WHEEL_MASK) as usize;
                fired += drain_bucket(&mut self.buckets, &mut self.slab, b, tick, expired_out);
            }
            self.current_ms = now_ms;
            return fired;
        }
        self.advance_large_jump(now_ms, expired_out)
    }

    fn advance_large_jump(&mut self, now_ms: u64, expired_out: &mut Vec<u64>) -> usize {
        self.scratch.clear();
        for b in 0..WHEEL_SLOTS {
            let mut cur = self.buckets[b].head;
            while cur != NONE_IDX {
                let node = self.slab.nodes[cur as usize];
                let next = node.next;
                if node.deadline_ms <= now_ms {
                    unlink(&mut self.buckets, &mut self.slab, b, cur);
                    self.slab.free(cur);
                    self.scratch.push((node.deadline_ms, node.seq, node.token));
                }
                cur = next;
            }
        }
        self.scratch.sort_unstable_by_key(|&(dl, seq, _)| (dl, seq));
        let fired = self.scratch.len();
        for &(_, _, token) in &self.scratch {
            expired_out.push(token);
        }
        self.current_ms = now_ms;
        fired
    }
}

impl Default for TimingWheel {
    fn default() -> Self {
        Self::new(0)
    }
}
