//! Constant-time canonical byte encoding/decoding and predicates for GF(2^255 - 19).

use crate::lowlevel::ct_is_zero_u64;

use super::limbs::{Fe, MASK51};

#[inline(always)]
const fn load_le_u64(bytes: &[u8; 32], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

impl Fe {
    /// Decode a 32-byte little-endian integer into `GF(2^255 - 19)`, masking bit 255
    /// per RFC 7748 section 5 and RFC 8032 section 5.1.3.
    #[inline(always)]
    pub const fn from_bytes(bytes: &[u8; 32]) -> Fe {
        let l0 = load_le_u64(bytes, 0) & MASK51;
        let l1 = (load_le_u64(bytes, 6) >> 3) & MASK51;
        let l2 = (load_le_u64(bytes, 12) >> 6) & MASK51;
        let l3 = (load_le_u64(bytes, 19) >> 1) & MASK51;
        let l4 = (load_le_u64(bytes, 24) >> 12) & MASK51;
        Fe([l0, l1, l2, l3, l4])
    }

    /// Fully reduce `self` modulo `2^255 - 19` into canonical limbs in `[0, p - 1]`.
    fn reduce_canonical(&self) -> [u64; 5] {
        let mut h = self.reduce_weak().0;

        // Second carry pass ensures every limb is strictly `< 2^51`,
        // so the represented integer is in `[0, 2^255 - 1]`.
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c3;
        let c4 = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c4 * 19;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;

        // `q = 1` iff `h >= 2^255 - 19`, else `0`.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        // Subtract `q * (2^255 - 19)` via `(h + 19 * q) mod 2^255`.
        h[0] += 19 * q;
        let k0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += k0;
        let k1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += k1;
        let k2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += k2;
        let k3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] = (h[4] + k3) & MASK51;

        h
    }

    /// Encode `self` as a canonical 32-byte little-endian integer in `[0, 2^255 - 20]`.
    pub fn to_bytes(&self) -> [u8; 32] {
        let h = self.reduce_canonical();
        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    /// Returns `1` iff the canonical representative is odd (RFC 8032 "negative"), else `0`.
    #[inline]
    pub fn is_negative(&self) -> u8 {
        (self.reduce_canonical()[0] & 1) as u8
    }

    /// Returns `1` iff `self == 0 (mod p)` in constant time, else `0`.
    #[inline]
    pub fn is_zero(&self) -> u8 {
        let h = self.reduce_canonical();
        ct_is_zero_u64(h[0] | h[1] | h[2] | h[3] | h[4])
    }

    /// Constant-time canonical equality: returns `1` iff `self == rhs (mod p)`, else `0`.
    #[inline]
    pub fn ct_eq(&self, rhs: &Fe) -> u8 {
        let a = self.reduce_canonical();
        let b = rhs.reduce_canonical();
        let diff = (a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) | (a[3] ^ b[3]) | (a[4] ^ b[4]);
        ct_is_zero_u64(diff)
    }
}

impl PartialEq for Fe {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other) == 1
    }
}

impl Eq for Fe {}
