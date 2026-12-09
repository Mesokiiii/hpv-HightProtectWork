//! Branchless constant-time selection, conditional move, and conditional swap.

use crate::lowlevel::bits::endian::{load_u64_le, store_u64_le};
use super::ops::{ct_mask_u32, ct_mask_u64, ct_mask_u8};

/// Returns `a` if `choice == 0`, or `b` if `choice != 0` (branchless).
#[inline(always)]
pub fn ct_select_u8(a: u8, b: u8, choice: u8) -> u8 {
    let mask = ct_mask_u8(choice);
    a ^ (mask & (a ^ b))
}

/// Returns `a` if `choice == 0`, or `b` if `choice != 0` (branchless).
#[inline(always)]
pub fn ct_select_u32(a: u32, b: u32, choice: u8) -> u32 {
    let mask = ct_mask_u32(choice);
    a ^ (mask & (a ^ b))
}

/// Returns `a` if `choice == 0`, or `b` if `choice != 0` (branchless).
#[inline(always)]
pub fn ct_select_u64(a: u64, b: u64, choice: u8) -> u64 {
    let mask = ct_mask_u64(choice);
    a ^ (mask & (a ^ b))
}

/// Conditionally copies `src` into `dst` when `choice != 0`; leaves `dst` intact when `choice == 0`.
/// Panics if `dst.len() != src.len()`.
#[inline]
pub fn ct_cmov_bytes(dst: &mut [u8], src: &[u8], choice: u8) {
    assert_eq!(dst.len(), src.len(), "ct_cmov_bytes length mismatch");
    let mask64 = ct_mask_u64(choice);
    let mask8 = mask64 as u8;
    let len = dst.len();
    let mut i = 0usize;
    while i + 8 <= len {
        let d = load_u64_le(&dst[i..i + 8]);
        let s = load_u64_le(&src[i..i + 8]);
        store_u64_le(&mut dst[i..i + 8], d ^ (mask64 & (d ^ s)));
        i += 8;
    }
    while i < len {
        dst[i] ^= mask8 & (dst[i] ^ src[i]);
        i += 1;
    }
}

/// Conditionally swaps `*a` and `*b` when `choice != 0` (branchless).
#[inline(always)]
pub fn ct_cswap_u64(a: &mut u64, b: &mut u64, choice: u8) {
    let mask = ct_mask_u64(choice);
    let diff = mask & (*a ^ *b);
    *a ^= diff;
    *b ^= diff;
}

/// Conditionally swaps byte slices `a` and `b` when `choice != 0` (branchless).
/// Panics if `a.len() != b.len()`.
#[inline]
pub fn ct_cswap_bytes(a: &mut [u8], b: &mut [u8], choice: u8) {
    assert_eq!(a.len(), b.len(), "ct_cswap_bytes length mismatch");
    let mask64 = ct_mask_u64(choice);
    let mask8 = mask64 as u8;
    let len = a.len();
    let mut i = 0usize;
    while i + 8 <= len {
        let wa = load_u64_le(&a[i..i + 8]);
        let wb = load_u64_le(&b[i..i + 8]);
        let diff = mask64 & (wa ^ wb);
        store_u64_le(&mut a[i..i + 8], wa ^ diff);
        store_u64_le(&mut b[i..i + 8], wb ^ diff);
        i += 8;
    }
    while i < len {
        let diff = mask8 & (a[i] ^ b[i]);
        a[i] ^= diff;
        b[i] ^= diff;
        i += 1;
    }
}
