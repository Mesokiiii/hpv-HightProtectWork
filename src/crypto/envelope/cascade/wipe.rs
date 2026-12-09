//! Word-wise volatile buffer zeroization (8x fewer volatile stores than byte loops).

use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

/// Securely overwrites every byte of `buf` with `0` using 64-bit aligned volatile stores
/// for the interior and byte volatile stores for unaligned edges, followed by a `SeqCst` fence.
#[inline(never)]
pub(crate) fn fast_zeroize(buf: &mut [u8]) {
    let (head, mid, tail) = unsafe { buf.align_to_mut::<u64>() };
    for b in head.iter_mut() {
        unsafe { write_volatile(b as *mut u8, 0) };
    }
    for w in mid.iter_mut() {
        unsafe { write_volatile(w as *mut u64, 0) };
    }
    for b in tail.iter_mut() {
        unsafe { write_volatile(b as *mut u8, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}
