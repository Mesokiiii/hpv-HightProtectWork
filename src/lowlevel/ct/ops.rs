//! Branchless constant-time comparison and mask generation primitives.

use core::hint::black_box;

#[inline(always)]
fn barrier_u8(x: u8) -> u8 {
    black_box(x)
}

#[inline(always)]
fn barrier_u32(x: u32) -> u32 {
    black_box(x)
}

#[inline(always)]
fn barrier_u64(x: u64) -> u64 {
    black_box(x)
}

/// Returns `1` if `a == 0`, else `0` (constant-time).
#[inline(always)]
pub fn ct_is_zero_u8(a: u8) -> u8 {
    let v = barrier_u8(a) as u32;
    (((v | v.wrapping_neg()) >> 31) ^ 1) as u8
}

/// Returns `1` if `a != 0`, else `0` (constant-time).
#[inline(always)]
pub fn ct_is_nonzero_u8(a: u8) -> u8 {
    ct_is_zero_u8(a) ^ 1
}

/// Returns `1` if `a == 0`, else `0` (constant-time).
#[inline(always)]
pub fn ct_is_zero_u32(a: u32) -> u8 {
    let v = barrier_u32(a);
    (((v | v.wrapping_neg()) >> 31) ^ 1) as u8
}

/// Returns `1` if `a == 0`, else `0` (constant-time).
#[inline(always)]
pub fn ct_is_zero_u64(a: u64) -> u8 {
    let v = barrier_u64(a);
    (((v | v.wrapping_neg()) >> 63) ^ 1) as u8
}

/// Returns `1` if `a == b`, else `0` (constant-time).
#[inline(always)]
pub fn ct_eq_u8(a: u8, b: u8) -> u8 {
    ct_is_zero_u8(a ^ b)
}

/// Returns `1` if `a == b`, else `0` (constant-time).
#[inline(always)]
pub fn ct_eq_u32(a: u32, b: u32) -> u8 {
    ct_is_zero_u32(a ^ b)
}

/// Returns `1` if `a == b`, else `0` (constant-time).
#[inline(always)]
pub fn ct_eq_u64(a: u64, b: u64) -> u8 {
    ct_is_zero_u64(a ^ b)
}

/// Returns `1` if unsigned `a < b`, else `0` (constant-time).
#[inline(always)]
pub fn ct_lt_u32(a: u32, b: u32) -> u8 {
    let diff = (barrier_u32(a) as u64).wrapping_sub(barrier_u32(b) as u64);
    (diff >> 63) as u8
}

/// Returns `1` if unsigned `a < b`, else `0` (constant-time).
#[inline(always)]
pub fn ct_lt_u64(a: u64, b: u64) -> u8 {
    let a = barrier_u64(a);
    let b = barrier_u64(b);
    let x = a ^ b;
    let d = a.wrapping_sub(b) ^ b;
    ((a ^ (x | d)) >> 63) as u8
}

/// Expands `choice` to `0x00` if `choice == 0`, or `0xFF` if `choice != 0`.
#[inline(always)]
pub fn ct_mask_u8(choice: u8) -> u8 {
    ct_is_nonzero_u8(choice).wrapping_neg()
}

/// Expands `choice` to `0` if `choice == 0`, or `u32::MAX` if `choice != 0`.
#[inline(always)]
pub fn ct_mask_u32(choice: u8) -> u32 {
    (ct_is_nonzero_u8(choice) as u32).wrapping_neg()
}

/// Expands `choice` to `0` if `choice == 0`, or `u64::MAX` if `choice != 0`.
#[inline(always)]
pub fn ct_mask_u64(choice: u8) -> u64 {
    (ct_is_nonzero_u8(choice) as u64).wrapping_neg()
}
