//! 64-byte cache-line alignment wrapper to eliminate false sharing across CPU cores.

use core::ops::{Deref, DerefMut};

/// Typical x86_64 / ARM64 L1 cache line size in bytes.
pub const CACHE_LINE_SIZE: usize = 64;

/// Wraps `T` with 64-byte alignment so hot atomics and state sit on distinct cache lines.
#[repr(C, align(64))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CacheAligned<T>(pub T);

impl<T> CacheAligned<T> {
    /// Creates a new 64-byte-aligned wrapper around `value`.
    #[inline(always)]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Consumes the wrapper and returns the inner value.
    #[inline(always)]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for CacheAligned<T> {
    type Target = T;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for CacheAligned<T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T> AsRef<T> for CacheAligned<T> {
    #[inline(always)]
    fn as_ref(&self) -> &T {
        &self.0
    }
}

impl<T> AsMut<T> for CacheAligned<T> {
    #[inline(always)]
    fn as_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T> From<T> for CacheAligned<T> {
    #[inline(always)]
    fn from(value: T) -> Self {
        Self(value)
    }
}
