//! Constant-time byte-slice and fixed-array equality/zero checks.

use crate::lowlevel::bits::endian::load_u64_le;
use super::ops::ct_is_zero_u64;

/// Compares two byte slices in constant time with respect to their contents.
/// Returns `false` immediately if lengths differ (lengths are public metadata).
#[inline]
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let len = a.len();
    let mut acc = 0u64;
    let mut i = 0usize;
    while i + 8 <= len {
        acc |= load_u64_le(&a[i..i + 8]) ^ load_u64_le(&b[i..i + 8]);
        i += 8;
    }
    let mut tail = 0u8;
    while i < len {
        tail |= a[i] ^ b[i];
        i += 1;
    }
    ct_is_zero_u64(acc | (tail as u64)) == 1
}

/// Constant-time equality for 16-byte authentication tags (Poly1305 / AES-GCM).
#[inline]
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let w0 = load_u64_le(&a[0..8]) ^ load_u64_le(&b[0..8]);
    let w1 = load_u64_le(&a[8..16]) ^ load_u64_le(&b[8..16]);
    ct_is_zero_u64(w0 | w1) == 1
}

/// Constant-time equality for 32-byte digests, keys, and shared secrets.
#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let w0 = load_u64_le(&a[0..8]) ^ load_u64_le(&b[0..8]);
    let w1 = load_u64_le(&a[8..16]) ^ load_u64_le(&b[8..16]);
    let w2 = load_u64_le(&a[16..24]) ^ load_u64_le(&b[16..24]);
    let w3 = load_u64_le(&a[24..32]) ^ load_u64_le(&b[24..32]);
    ct_is_zero_u64((w0 | w1) | (w2 | w3)) == 1
}

/// Returns `true` iff all 32 bytes are `0` (constant-time; useful for X25519 low-order checks).
#[inline]
pub fn ct_is_zero_32(a: &[u8; 32]) -> bool {
    let w0 = load_u64_le(&a[0..8]);
    let w1 = load_u64_le(&a[8..16]);
    let w2 = load_u64_le(&a[16..24]);
    let w3 = load_u64_le(&a[24..32]);
    ct_is_zero_u64((w0 | w1) | (w2 | w3)) == 1
}
