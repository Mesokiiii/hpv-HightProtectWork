//! RAII fixed-size secret buffer with automatic volatile zeroization on `Drop`.

use core::fmt;
use crate::lowlevel::ct::compare::ct_eq_slice;
use super::zeroize::{zeroize_slice, Zeroize};

/// Fixed-size secret byte buffer that automatically zeroizes itself on `Drop`.
/// Equality comparisons run in constant time and `Debug` output is redacted.
pub struct SecretBuf<const N: usize>([u8; N]);

impl<const N: usize> SecretBuf<N> {
    /// Wraps an array of secret bytes.
    #[inline(always)]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Creates an all-zero `SecretBuf`.
    #[inline(always)]
    pub const fn zeroed() -> Self {
        Self([0u8; N])
    }

    /// Copies `src` into a `SecretBuf` if `src.len() == N`, returning `None` otherwise.
    #[inline]
    pub fn from_slice(src: &[u8]) -> Option<Self> {
        if src.len() != N {
            return None;
        }
        let mut out = [0u8; N];
        out.copy_from_slice(src);
        Some(Self(out))
    }

    /// Returns a shared reference to the underlying `[u8; N]` (coerces to `&[u8]`).
    #[inline(always)]
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    /// Returns a mutable reference to the underlying `[u8; N]` (coerces to `&mut [u8]`).
    #[inline(always)]
    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    /// Returns the fixed byte length `N`.
    #[inline(always)]
    pub const fn len(&self) -> usize {
        N
    }

    /// Returns `true` if `N == 0`.
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }
}

impl<const N: usize> Zeroize for SecretBuf<N> {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

impl<const N: usize> Drop for SecretBuf<N> {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const N: usize> Default for SecretBuf<N> {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

impl<const N: usize> From<[u8; N]> for SecretBuf<N> {
    #[inline]
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> AsRef<[u8]> for SecretBuf<N> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsMut<[u8]> for SecretBuf<N> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const N: usize> PartialEq for SecretBuf<N> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(&self.0, &other.0)
    }
}

impl<const N: usize> Eq for SecretBuf<N> {}

impl<const N: usize> fmt::Debug for SecretBuf<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBuf<{}>([REDACTED])", N)
    }
}
