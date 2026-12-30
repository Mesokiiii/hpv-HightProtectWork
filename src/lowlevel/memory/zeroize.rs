//! Volatile secret zeroization trait and slice/array helpers.

use core::mem::MaybeUninit;
use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

pub use super::secret::SecretBuf;

/// Trait for securely wiping secret material from memory without dead-store elimination.
pub trait Zeroize {
    /// Overwrites all secret bytes with zeros using volatile stores and a `SeqCst` fence.
    fn zeroize(&mut self);
}

/// Securely overwrites every byte of `buf` with `0` using `write_volatile` + `SeqCst` fence.
#[inline(never)]
pub fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { write_volatile(b as *mut u8, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Alias for `zeroize_slice` for ergonomic byte-buffer wiping.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    zeroize_slice(buf);
}

#[inline(never)]
fn zeroize_words<T: Copy>(buf: &mut [T], zero: T) {
    for elem in buf.iter_mut() {
        unsafe { write_volatile(elem as *mut T, zero) };
    }
    compiler_fence(Ordering::SeqCst);
}

impl Zeroize for [u8] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_slice(self);
    }
}

impl Zeroize for [i16] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_words(self, 0i16);
    }
}

impl Zeroize for [u32] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_words(self, 0u32);
    }
}

impl Zeroize for [u64] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_words(self, 0u64);
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_slice(self.as_mut_slice());
    }
}

impl<const N: usize> Zeroize for [i16; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_words(self.as_mut_slice(), 0i16);
    }
}

impl<const N: usize> Zeroize for [u32; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_words(self.as_mut_slice(), 0u32);
    }
}

impl<const N: usize> Zeroize for [u64; N] {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_words(self.as_mut_slice(), 0u64);
    }
}

impl<const M: usize, const N: usize> Zeroize for [[u8; M]; N] {
    #[inline]
    fn zeroize(&mut self) {
        for row in self.iter_mut() {
            zeroize_slice(row.as_mut_slice());
        }
    }
}

impl<const M: usize, const N: usize> Zeroize for [[u32; M]; N] {
    #[inline]
    fn zeroize(&mut self) {
        for row in self.iter_mut() {
            zeroize_words(row.as_mut_slice(), 0u32);
        }
    }
}

#[inline(never)]
fn zeroize_maybe_uninit(buf: &mut [MaybeUninit<u8>]) {
    for b in buf.iter_mut() {
        // SAFETY: Writing through `as_mut_ptr` initializes each byte without reading uninit data.
        unsafe { write_volatile(b.as_mut_ptr(), 0u8) };
    }
    compiler_fence(Ordering::SeqCst);
}

impl Zeroize for Vec<u8> {
    #[inline]
    fn zeroize(&mut self) {
        self.clear();
        zeroize_maybe_uninit(self.spare_capacity_mut());
    }
}
