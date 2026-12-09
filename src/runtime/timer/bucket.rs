//! Bucket list operations for the 256-slot hashed timing wheel.

use super::entry::{BucketList, TimerSlab, NONE_IDX};

/// Number of hashed slots in the timing wheel (power of two for bitmask indexing).
pub const WHEEL_SLOTS: usize = 256;
pub(crate) const WHEEL_MASK: u64 = (WHEEL_SLOTS as u64) - 1;

/// Appends node `idx` to the tail of `buckets[bucket]` in O(1) to preserve FIFO order.
#[inline]
pub(crate) fn push_back(buckets: &mut [BucketList; WHEEL_SLOTS], slab: &mut TimerSlab, bucket: usize, idx: u32) {
    let tail = buckets[bucket].tail;
    slab.nodes[idx as usize].prev = tail;
    slab.nodes[idx as usize].next = NONE_IDX;
    if tail != NONE_IDX {
        slab.nodes[tail as usize].next = idx;
    } else {
        buckets[bucket].head = idx;
    }
    buckets[bucket].tail = idx;
}

/// Unlinks node `idx` from `buckets[bucket]` in O(1).
#[inline]
pub(crate) fn unlink(buckets: &mut [BucketList; WHEEL_SLOTS], slab: &mut TimerSlab, bucket: usize, idx: u32) {
    let prev = slab.nodes[idx as usize].prev;
    let next = slab.nodes[idx as usize].next;
    if prev != NONE_IDX {
        slab.nodes[prev as usize].next = next;
    } else {
        buckets[bucket].head = next;
    }
    if next != NONE_IDX {
        slab.nodes[next as usize].prev = prev;
    } else {
        buckets[bucket].tail = prev;
    }
    slab.nodes[idx as usize].prev = NONE_IDX;
    slab.nodes[idx as usize].next = NONE_IDX;
}

/// Drains all entries in `bucket` with `deadline_ms <= cutoff_ms` into `expired_out`.
#[inline]
pub(crate) fn drain_bucket(
    buckets: &mut [BucketList; WHEEL_SLOTS],
    slab: &mut TimerSlab,
    bucket: usize,
    cutoff_ms: u64,
    expired_out: &mut Vec<u64>,
) -> usize {
    let mut fired = 0;
    let mut cur = buckets[bucket].head;
    while cur != NONE_IDX {
        let node = slab.nodes[cur as usize];
        let next = node.next;
        if node.deadline_ms <= cutoff_ms {
            unlink(buckets, slab, bucket, cur);
            slab.free(cur);
            expired_out.push(node.token);
            fired += 1;
        }
        cur = next;
    }
    fired
}
