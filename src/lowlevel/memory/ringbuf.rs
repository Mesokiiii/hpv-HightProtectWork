//! Cache-line-padded SPSC ring buffer with sound shared guards and lock-free `split()`.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::aligned::CacheAligned;
use super::ringbuf_split::SideLockGuard;
pub use super::ringbuf_split::{SpscConsumer, SpscProducer};

struct SideState {
    idx: AtomicUsize,
    lock: AtomicBool,
}

/// Cache-line-padded ring buffer with power-of-2 capacity `N` (`N >= 2`).
///
/// Shared `push(&self)` / `pop(&self)` serialize per-side access with separate cache-aligned
/// atomic guards so `Sync` is sound even under concurrent calls. Use [`SpscRing::split`] for
/// wait-free, `!Sync` producer/consumer handles with zero lock overhead.
#[repr(C)]
pub struct SpscRing<T, const N: usize> {
    cons: CacheAligned<SideState>,
    prod: CacheAligned<SideState>,
    buf: UnsafeCell<[MaybeUninit<T>; N]>,
}

unsafe impl<T: Send, const N: usize> Send for SpscRing<T, N> {}
unsafe impl<T: Send, const N: usize> Sync for SpscRing<T, N> {}

impl<T, const N: usize> SpscRing<T, N> {
    /// Creates an empty `SpscRing` with power-of-2 capacity `N` (`N >= 2`).
    pub const fn new() -> Self {
        const {
            assert!(N >= 2 && N.is_power_of_two(), "SpscRing N must be a power of 2 >= 2");
        }
        Self {
            cons: CacheAligned::new(SideState { idx: AtomicUsize::new(0), lock: AtomicBool::new(false) }),
            prod: CacheAligned::new(SideState { idx: AtomicUsize::new(0), lock: AtomicBool::new(false) }),
            buf: UnsafeCell::new([const { MaybeUninit::uninit() }; N]),
        }
    }

    #[inline(always)]
    pub const fn capacity(&self) -> usize { N }

    /// Splits exclusive ownership into wait-free `Send + !Sync` producer and consumer halves.
    #[inline]
    pub fn split(&mut self) -> (SpscProducer<'_, T, N>, SpscConsumer<'_, T, N>) {
        (SpscProducer::new(self), SpscConsumer::new(self))
    }

    /// # Safety
    /// Caller must ensure at most one thread executes producer operations at a time.
    #[inline]
    pub(super) unsafe fn push_exclusive(&self, value: T) -> Result<(), T> {
        let tail = self.prod.idx.load(Ordering::Relaxed);
        let head = self.cons.idx.load(Ordering::Acquire);
        if tail.wrapping_sub(head) == N {
            return Err(value);
        }
        (*self.buf.get())[tail & (N - 1)].write(value);
        self.prod.idx.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// # Safety
    /// Caller must ensure at most one thread executes consumer operations at a time.
    #[inline]
    pub(super) unsafe fn pop_exclusive(&self) -> Option<T> {
        let head = self.cons.idx.load(Ordering::Relaxed);
        let tail = self.prod.idx.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let value = (*self.buf.get())[head & (N - 1)].assume_init_read();
        self.cons.idx.store(head.wrapping_add(1), Ordering::Release);
        Some(value)
    }

    /// Pushes `value` (guarded per-side for sound `Sync` access). Returns `Err(value)` if full.
    #[inline]
    pub fn push(&self, value: T) -> Result<(), T> {
        let _guard = SideLockGuard::acquire(&self.prod.lock);
        // SAFETY: `SideLockGuard` guarantees exclusive producer-side access.
        unsafe { self.push_exclusive(value) }
    }

    /// Pops the oldest element (guarded per-side for sound `Sync` access), or `None` if empty.
    #[inline]
    pub fn pop(&self) -> Option<T> {
        let _guard = SideLockGuard::acquire(&self.cons.lock);
        // SAFETY: `SideLockGuard` guarantees exclusive consumer-side access.
        unsafe { self.pop_exclusive() }
    }

    #[inline]
    fn snapshot(&self) -> (usize, usize) {
        loop {
            let head1 = self.cons.idx.load(Ordering::Acquire);
            let tail = self.prod.idx.load(Ordering::Acquire);
            let head2 = self.cons.idx.load(Ordering::Acquire);
            if head1 == head2 {
                return (head1, tail);
            }
        }
    }

    /// Consistent snapshot count of queued elements (wraparound-safe).
    #[inline]
    pub fn len(&self) -> usize {
        let (head, tail) = self.snapshot();
        tail.wrapping_sub(head).min(N)
    }

    #[inline]
    pub fn is_empty(&self) -> bool { self.len() == 0 }

    #[inline]
    pub fn is_full(&self) -> bool { self.len() == N }

    #[cfg(test)]
    pub(crate) fn set_indices_for_test(&mut self, idx: usize) {
        *self.cons.idx.get_mut() = idx;
        *self.prod.idx.get_mut() = idx;
    }
}

impl<T, const N: usize> Default for SpscRing<T, N> {
    fn default() -> Self { Self::new() }
}

impl<T, const N: usize> Drop for SpscRing<T, N> {
    fn drop(&mut self) {
        let mut head = *self.cons.idx.get_mut();
        let tail = *self.prod.idx.get_mut();
        let slots = self.buf.get_mut();
        while head != tail {
            unsafe { slots[head & (N - 1)].assume_init_drop(); }
            head = head.wrapping_add(1);
        }
    }
}
