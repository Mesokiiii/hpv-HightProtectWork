//! 4x64-bit radix-2^64 representation, constant-time linear ops, and paired swap.

use core::arch::x86_64::{_addcarry_u64, _subborrow_u64};

use crate::lowlevel::{ct_mask_u64, Zeroize};

/// Field element in `GF(2^255 - 19)` represented in radix 2^64 (`[0, 2^256 - 1]`).
#[derive(Copy, Clone, Debug)]
pub struct Fe64(pub [u64; 4]);

impl Fe64 {
    /// Additive identity `0`.
    pub const ZERO: Fe64 = Fe64([0, 0, 0, 0]);
    /// Multiplicative identity `1`.
    pub const ONE: Fe64 = Fe64([1, 0, 0, 0]);

    /// Branchless field addition `self + rhs (mod 2^256 - 38)`.
    #[inline(always)]
    pub fn add(self, rhs: Fe64) -> Fe64 {
        let mut r = [0u64; 4];
        let mut c = _addcarry_u64(0, self.0[0], rhs.0[0], &mut r[0]);
        c = _addcarry_u64(c, self.0[1], rhs.0[1], &mut r[1]);
        c = _addcarry_u64(c, self.0[2], rhs.0[2], &mut r[2]);
        c = _addcarry_u64(c, self.0[3], rhs.0[3], &mut r[3]);

        let fold = 0u64.wrapping_sub(c as u64) & 38;
        c = _addcarry_u64(0, r[0], fold, &mut r[0]);
        c = _addcarry_u64(c, r[1], 0, &mut r[1]);
        c = _addcarry_u64(c, r[2], 0, &mut r[2]);
        c = _addcarry_u64(c, r[3], 0, &mut r[3]);
        r[0] = r[0].wrapping_add(0u64.wrapping_sub(c as u64) & 38);
        Fe64(r)
    }

    /// Branchless field subtraction `self - rhs (mod 2^256 - 38)`.
    #[inline(always)]
    pub fn sub(self, rhs: Fe64) -> Fe64 {
        let mut r = [0u64; 4];
        let mut bw = _subborrow_u64(0, self.0[0], rhs.0[0], &mut r[0]);
        bw = _subborrow_u64(bw, self.0[1], rhs.0[1], &mut r[1]);
        bw = _subborrow_u64(bw, self.0[2], rhs.0[2], &mut r[2]);
        bw = _subborrow_u64(bw, self.0[3], rhs.0[3], &mut r[3]);

        let fold = 0u64.wrapping_sub(bw as u64) & 38;
        bw = _subborrow_u64(0, r[0], fold, &mut r[0]);
        bw = _subborrow_u64(bw, r[1], 0, &mut r[1]);
        bw = _subborrow_u64(bw, r[2], 0, &mut r[2]);
        bw = _subborrow_u64(bw, r[3], 0, &mut r[3]);
        r[0] = r[0].wrapping_sub(0u64.wrapping_sub(bw as u64) & 38);
        Fe64(r)
    }

    /// Branchless constant-time swap of `(x2, x3)` and `(z2, z3)` using a single mask.
    #[inline(always)]
    pub fn ct_swap_pair(x2: &mut Fe64, x3: &mut Fe64, z2: &mut Fe64, z3: &mut Fe64, choice: u8) {
        let mask = ct_mask_u64(choice);
        let mut i = 0;
        while i < 4 {
            let dx = mask & (x2.0[i] ^ x3.0[i]);
            x2.0[i] ^= dx;
            x3.0[i] ^= dx;
            let dz = mask & (z2.0[i] ^ z3.0[i]);
            z2.0[i] ^= dz;
            z3.0[i] ^= dz;
            i += 1;
        }
    }
}

impl Zeroize for Fe64 {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
