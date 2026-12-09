//! Canonical encoding/decoding and 5x51-bit <-> 4x64-bit conversions for `Fe64`.

use core::arch::x86_64::_addcarry_u64;

use crate::crypto::classical::fe25519::limbs::{Fe, MASK51};
use crate::lowlevel::ct_mask_u64;

use super::arith::Fe64;

const MASK63: u64 = 0x7fff_ffff_ffff_ffff;

#[inline(always)]
fn load_le(bytes: &[u8; 32], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

impl Fe64 {
    /// Decode a 32-byte little-endian integer, masking bit 255 per RFC 7748 section 5.
    #[inline(always)]
    pub fn from_bytes(bytes: &[u8; 32]) -> Fe64 {
        Fe64([
            load_le(bytes, 0),
            load_le(bytes, 8),
            load_le(bytes, 16),
            load_le(bytes, 24) & MASK63,
        ])
    }

    /// Convert a weakly-reduced 5x51-bit `Fe` into 4x64-bit `Fe64`.
    #[inline(always)]
    pub fn from_fe(fe: &Fe) -> Fe64 {
        let mut h = fe.reduce_weak().0;
        h[2] += h[1] >> 51;
        h[1] &= MASK51;
        h[3] += h[2] >> 51;
        h[2] &= MASK51;
        h[4] += h[3] >> 51;
        h[3] &= MASK51;
        h[0] += (h[4] >> 51) * 19;
        h[4] &= MASK51;
        h[1] += h[0] >> 51;
        h[0] &= MASK51;

        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);
        Fe64([w0, w1, w2, w3])
    }

    /// Convert 4x64-bit `Fe64` back into weakly-reduced 5x51-bit `Fe`.
    #[inline(always)]
    pub fn to_fe(self) -> Fe {
        let [w0, w1, w2, w3] = self.0;
        let l0 = w0 & MASK51;
        let l1 = ((w0 >> 51) | (w1 << 13)) & MASK51;
        let l2 = ((w1 >> 38) | (w2 << 26)) & MASK51;
        let l3 = ((w2 >> 25) | (w3 << 39)) & MASK51;
        let l4 = (w3 >> 12) & MASK51;
        let hi = w3 >> 63;
        Fe([l0 + hi * 19, l1, l2, l3, l4]).reduce_weak()
    }

    /// Constant-time canonical 32-byte little-endian encoding in `[0, 2^255 - 20]`.
    #[inline(always)]
    pub fn to_bytes(self) -> [u8; 32] {
        // Fold bit 255 -> r in [0, 2^255 + 18] < 2*p.
        let hi = self.0[3] >> 63;
        let mut r = [self.0[0], self.0[1], self.0[2], self.0[3] & MASK63];
        let mut c = _addcarry_u64(0, r[0], hi * 19, &mut r[0]);
        c = _addcarry_u64(c, r[1], 0, &mut r[1]);
        c = _addcarry_u64(c, r[2], 0, &mut r[2]);
        r[3] += c as u64;

        // t = r + 19; bit 255 of t is 1 iff r >= 2^255 - 19 = p.
        let mut t = [0u64; 4];
        let mut c = _addcarry_u64(0, r[0], 19, &mut t[0]);
        c = _addcarry_u64(c, r[1], 0, &mut t[1]);
        c = _addcarry_u64(c, r[2], 0, &mut t[2]);
        t[3] = r[3] + (c as u64);

        let mask = ct_mask_u64((t[3] >> 63) as u8);
        t[3] &= MASK63;

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&(r[0] ^ (mask & (r[0] ^ t[0]))).to_le_bytes());
        out[8..16].copy_from_slice(&(r[1] ^ (mask & (r[1] ^ t[1]))).to_le_bytes());
        out[16..24].copy_from_slice(&(r[2] ^ (mask & (r[2] ^ t[2]))).to_le_bytes());
        out[24..32].copy_from_slice(&(r[3] ^ (mask & (r[3] ^ t[3]))).to_le_bytes());
        out
    }
}
