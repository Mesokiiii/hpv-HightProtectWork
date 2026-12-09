//! Cache-line-padded, lock-free single-producer/single-consumer (SPSC) ring buffer.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicUsize, Ordering};
use super::aligned::CacheAligned;

/// Lock-free SPSC ring buffer with power-of-2 capacity `N` and 64-byte padded indices.
///
/// Safety contract: at most ONE thread may call `push` concurrently and at most ONE
/// thread may call `pop` concurrently (single-producer, single-consumer).
#[repr(C)]
pub struct SpscRing<T, const N: usize> {
    head: CacheAligned<AtomicUsize>,
    tail: CacheAligned<AtomicUsize>,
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
            head: CacheAligned::new(AtomicUsize::new(0)),
            tail: CacheAligned::new(AtomicUsize::new(0)),
            buf: UnsafeCell::new([const { MaybeUninit::uninit() }; N]),
        }
    }

    /// Fixed capacity `N`.
    #[inline(always)]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Pushes `value` into the ring (producer-side only). Returns `Err(value)` if full.
    #[inline]
    pub fn push(&self, value: T) -> Result<(), T> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail.wrapping_sub(head) == N {
            return Err(value);
        }
        let idx = tail & (N - 1);
        unsafe {
            (*self.buf.get())[idx].write(value);
        }
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Pops the oldest element from the ring (consumer-side only), or `None` if empty.
    #[inline]
    pub fn pop(&self) -> Option<T> {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = head & (N - 1);
        let value = unsafe { (*self.buf.get())[idx].assume_init_read() };
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Some(value)
    }

    /// Approximate number of elements currently queued.
    #[inline]
    pub fn len(&self) -> usize {
        let tail = self.tail.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        tail.wrapping_sub(head).min(N)
    }

    /// Returns `true` if the ring appears empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.head.load(Ordering::Acquire) == self.tail.load(Ordering::Acquire)
    }

    /// Returns `true` if the ring appears full.
    #[inline]
    pub fn is_full(&self) -> bool {
        let tail = self.tail.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        tail.wrapping_sub(head) == N
    }

    #[cfg(test)]
    pub(crate) fn set_indices_for_test(&mut self, idx: usize) {
        *self.head.0.get_mut() = idx;
        *self.tail.0.get_mut() = idx;
    }
}

impl<T, const N: usize> Default for SpscRing<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> Drop for SpscRing<T, N> {
    fn drop(&mut self) {
        let mut head = *self.head.0.get_mut();
        let tail = *self.tail.0.get_mut();
        let slots = self.buf.get_mut();
        while head != tail {
            unsafe {
                slots[head & (N - 1)].assume_init_drop();
            }
            head = head.wrapping_add(1);
        }
    }
}
