//! Wait-free, `!Sync` split producer/consumer handles and per-side guard for [`SpscRing`].

use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, Ordering};

use super::ringbuf::SpscRing;

pub(super) struct SideLockGuard<'a>(&'a AtomicBool);

impl<'a> SideLockGuard<'a> {
    #[inline]
    pub(super) fn acquire(lock: &'a AtomicBool) -> Self {
        while lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self(lock)
    }
}

impl Drop for SideLockGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Wait-free producer endpoint (`Send`, `!Sync`) returned by [`SpscRing::split`].
pub struct SpscProducer<'a, T, const N: usize> {
    ring: &'a SpscRing<T, N>,
    _not_sync: PhantomData<*const ()>,
}

/// Wait-free consumer endpoint (`Send`, `!Sync`) returned by [`SpscRing::split`].
pub struct SpscConsumer<'a, T, const N: usize> {
    ring: &'a SpscRing<T, N>,
    _not_sync: PhantomData<*const ()>,
}

// SAFETY: `SpscProducer` owns exclusive producer-side access and only moves `T` in.
unsafe impl<T: Send, const N: usize> Send for SpscProducer<'_, T, N> {}
// SAFETY: `SpscConsumer` owns exclusive consumer-side access and only moves `T` out.
unsafe impl<T: Send, const N: usize> Send for SpscConsumer<'_, T, N> {}

impl<'a, T, const N: usize> SpscProducer<'a, T, N> {
    #[inline]
    pub(super) const fn new(ring: &'a SpscRing<T, N>) -> Self {
        Self { ring, _not_sync: PhantomData }
    }

    #[inline]
    pub fn push(&mut self, value: T) -> Result<(), T> {
        // SAFETY: `&mut self` + `!Sync` + `&mut SpscRing` borrow in `split()` guarantees
        // exclusive producer-side access with zero concurrent `SpscRing::push` calls.
        unsafe { self.ring.push_exclusive(value) }
    }

    #[inline] pub fn len(&self) -> usize { self.ring.len() }
    #[inline] pub fn is_empty(&self) -> bool { self.ring.is_empty() }
    #[inline] pub fn is_full(&self) -> bool { self.ring.is_full() }
    #[inline(always)] pub const fn capacity(&self) -> usize { N }
}

impl<'a, T, const N: usize> SpscConsumer<'a, T, N> {
    #[inline]
    pub(super) const fn new(ring: &'a SpscRing<T, N>) -> Self {
        Self { ring, _not_sync: PhantomData }
    }

    #[inline]
    pub fn pop(&mut self) -> Option<T> {
        // SAFETY: `&mut self` + `!Sync` + `&mut SpscRing` borrow in `split()` guarantees
        // exclusive consumer-side access with zero concurrent `SpscRing::pop` calls.
        unsafe { self.ring.pop_exclusive() }
    }

    #[inline] pub fn len(&self) -> usize { self.ring.len() }
    #[inline] pub fn is_empty(&self) -> bool { self.ring.is_empty() }
    #[inline] pub fn is_full(&self) -> bool { self.ring.is_full() }
    #[inline(always)] pub const fn capacity(&self) -> usize { N }
}
