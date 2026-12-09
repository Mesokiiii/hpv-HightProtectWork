//! Radix-2^51 limb representation and constant-time linear ops for GF(2^255 - 19).

use crate::lowlevel::{ct_mask_u64, Zeroize};

/// 51-bit limb mask: `(1 << 51) - 1`.
pub const MASK51: u64 = (1u64 << 51) - 1;

/// Limb 0 of `4 * p = 4 * (2^255 - 19)` in radix 2^51 (`2^53 - 76`).
const P4_0: u64 = 4 * ((1u64 << 51) - 19);
/// Limbs 1..=4 of `4 * p` in radix 2^51 (`2^53 - 4`).
const P4_1: u64 = 4 * ((1u64 << 51) - 1);

/// Element of the Curve25519 prime field `GF(2^255 - 19)` in radix 2^51.
///
/// Represents `sum_{i=0..5} limbs[i] * 2^(51 * i) (mod 2^255 - 19)`.
/// All arithmetic methods maintain weak limb bounds (`limbs[i] <= 2^51`).
#[derive(Copy, Clone, Debug)]
pub struct Fe(pub [u64; 5]);

impl Fe {
    /// Additive identity `0`.
    pub const ZERO: Fe = Fe([0, 0, 0, 0, 0]);

    /// Multiplicative identity `1`.
    pub const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    /// Principal square root of `-1` mod `2^255 - 19`: `2^((p - 1) / 4) mod p`.
    /// Matches RFC 8032 section 5.1 (`sqrt(-1)`).
    pub const SQRT_M1: Fe = Fe([
        0x0006_1b27_4a0e_a0b0,
        0x0000_d5a5_fc8f_189d,
        0x0007_ef5e_9cbd_0c60,
        0x0007_8595_a680_4c9e,
        0x0002_b832_4804_fc1d,
    ]);

    /// Construct a field element from a 64-bit unsigned integer.
    #[inline(always)]
    pub const fn from_u64(v: u64) -> Fe {
        Fe([v & MASK51, v >> 51, 0, 0, 0])
    }

    /// Branchless carry-propagation pass ensuring `limbs[i] <= 2^51`.
    #[inline(always)]
    pub fn reduce_weak(&self) -> Fe {
        let mut h0 = self.0[0];
        let mut h1 = self.0[1];
        let mut h2 = self.0[2];
        let mut h3 = self.0[3];
        let mut h4 = self.0[4];

        h1 += h0 >> 51;
        h0 &= MASK51;
        h2 += h1 >> 51;
        h1 &= MASK51;
        h3 += h2 >> 51;
        h2 &= MASK51;
        h4 += h3 >> 51;
        h3 &= MASK51;
        h0 += (h4 >> 51) * 19;
        h4 &= MASK51;
        h1 += h0 >> 51;
        h0 &= MASK51;

        Fe([h0, h1, h2, h3, h4])
    }

    /// Constant-time field addition `self + rhs (mod p)`.
    #[inline(always)]
    pub fn add(&self, rhs: &Fe) -> Fe {
        Fe([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce_weak()
    }

    /// Constant-time field subtraction `self - rhs (mod p)`.
    #[inline(always)]
    pub fn sub(&self, rhs: &Fe) -> Fe {
        Fe([
            (self.0[0] + P4_0) - rhs.0[0],
            (self.0[1] + P4_1) - rhs.0[1],
            (self.0[2] + P4_1) - rhs.0[2],
            (self.0[3] + P4_1) - rhs.0[3],
            (self.0[4] + P4_1) - rhs.0[4],
        ])
        .reduce_weak()
    }

    /// Constant-time field negation `-self (mod p)`.
    #[inline(always)]
    pub fn neg(&self) -> Fe {
        Fe::ZERO.sub(self)
    }

    /// Branchless constant-time XOR swap: swaps `self` and `other` iff `choice != 0`.
    #[inline(always)]
    pub fn ct_swap(&mut self, other: &mut Fe, choice: u8) {
        let mask = ct_mask_u64(choice);
        let mut i = 0;
        while i < 5 {
            let diff = mask & (self.0[i] ^ other.0[i]);
            self.0[i] ^= diff;
            other.0[i] ^= diff;
            i += 1;
        }
    }

    /// Branchless constant-time assign: sets `*self = *other` iff `choice != 0`.
    #[inline(always)]
    pub fn ct_assign(&mut self, other: &Fe, choice: u8) {
        let mask = ct_mask_u64(choice);
        let mut i = 0;
        while i < 5 {
            self.0[i] ^= mask & (self.0[i] ^ other.0[i]);
            i += 1;
        }
    }

    /// Branchless constant-time select: returns `*other` iff `choice != 0`, else `*self`.
    #[inline(always)]
    pub fn ct_select(&self, other: &Fe, choice: u8) -> Fe {
        let mut out = *self;
        out.ct_assign(other, choice);
        out
    }

    /// Branchless constant-time negation: returns `-self` iff `choice != 0`, else `*self`.
    #[inline(always)]
    pub fn ct_neg(&self, choice: u8) -> Fe {
        let neg = self.neg();
        self.ct_select(&neg, choice)
    }
}

impl Zeroize for Fe {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
