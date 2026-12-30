//! Extended twisted Edwards coordinates `(X, Y, Z, T)` for Ed25519.
//! Curve equation: `-x^2 + y^2 = 1 + d*x^2*y^2` over `GF(2^255 - 19)`.

use crate::crypto::classical::fe25519::Fe;
use crate::lowlevel::ct::ct_eq_32;
use crate::lowlevel::memory::Zeroize;
use super::consts::{FE_BT, FE_BX, FE_BY, FE_D, FE_D2};
use super::coords::{CachedPoint, CompletedPoint, ProjPoint};

/// Point on Ed25519 in extended homogeneous coordinates `(X:Y:Z:T)` where `x=X/Z, y=Y/Z, xy=T/Z`.
#[derive(Copy, Clone, Debug)]
pub struct ExtPoint {
    pub x: Fe,
    pub y: Fe,
    pub z: Fe,
    pub t: Fe,
}

impl ExtPoint {
    /// Neutral identity element `(0, 1, 1, 0)`.
    #[inline(always)]
    pub const fn identity() -> Self {
        Self { x: Fe::ZERO, y: Fe::ONE, z: Fe::ONE, t: Fe::ZERO }
    }

    /// Standard RFC 8032 Ed25519 basepoint `B` (compile-time constant `Fe` limbs).
    #[inline(always)]
    pub const fn basepoint() -> Self {
        Self { x: FE_BX, y: FE_BY, z: Fe::ONE, t: FE_BT }
    }

    /// Curve negation `-(X, Y, Z, T) = (-X, Y, Z, -T)`.
    #[inline(always)]
    pub fn neg(&self) -> Self { Self { x: self.x.neg(), y: self.y, z: self.z, t: self.t.neg() } }

    /// Drops `T` to form a projective point `(X:Y:Z)` for fast `4S+3M` doublings.
    #[inline(always)]
    pub const fn to_proj(&self) -> ProjPoint { ProjPoint { x: self.x, y: self.y, z: self.z } }

    /// Returns `true` iff `self` lies in the small-order torsion subgroup (`[8] * self == O`).
    #[inline]
    pub fn is_small_order(&self) -> bool {
        self.to_proj().double().to_proj().double().to_proj().double().to_ext().ct_eq(&Self::identity())
    }

    /// Constant-time conditional assignment: `if choice != 0 { *self = *other }`.
    #[inline(always)]
    pub fn ct_assign(&mut self, other: &Self, choice: u8) {
        self.x.ct_assign(&other.x, choice);
        self.y.ct_assign(&other.y, choice);
        self.z.ct_assign(&other.z, choice);
        self.t.ct_assign(&other.t, choice);
    }

    /// Complete unified point addition (`add-2008-hwcd-3`, exception-free for `a = -1`).
    #[inline]
    pub fn add(&self, rhs: &Self) -> Self {
        let a = self.y.sub(&self.x).mul(&rhs.y.sub(&rhs.x));
        let b = self.y.add(&self.x).mul(&rhs.y.add(&rhs.x));
        let c = self.t.mul(&FE_D2).mul(&rhs.t);
        let zz = self.z.mul(&rhs.z);
        let d = zz.add(&zz);
        CompletedPoint { x: b.sub(&a), y: b.add(&a), z: d.add(&c), t: d.sub(&c) }.to_ext()
    }

    /// Dedicated point doubling (`dbl-2008-hwcd` for `a = -1`).
    #[inline]
    pub fn double(&self) -> Self {
        self.to_proj().double().to_ext()
    }

    /// Constant-time 4-bit fixed-window scalar multiplication `[scalar] * self`.
    pub fn scalarmult_ct(&self, scalar: &[u8; 32]) -> Self {
        let self_c = CachedPoint::from_ext(self);
        let mut table = [Self::identity(); 16];
        table[1] = *self;
        for i in 2..16 {
            table[i] = table[i - 1].add_cached(&self_c).to_ext();
        }
        let mut acc = Self::identity();
        for byte_idx in (0..32).rev() {
            let byte = scalar[byte_idx];
            if byte_idx != 31 {
                acc = double4(&acc);
            }
            acc = acc.add(&ct_lookup(&table, byte >> 4));
            acc = double4(&acc);
            acc = acc.add(&ct_lookup(&table, byte & 0x0f));
        }
        let out = acc;
        for pt in table.iter_mut() { pt.x.zeroize(); pt.y.zeroize(); pt.z.zeroize(); pt.t.zeroize(); }
        acc.x.zeroize(); acc.y.zeroize(); acc.z.zeroize(); acc.t.zeroize();
        out
    }

    /// Compresses point into canonical 32-byte RFC 8032 encoding.
    pub fn encode(&self) -> [u8; 32] {
        let recip = self.z.invert();
        let x = self.x.mul(&recip);
        let y = self.y.mul(&recip);
        let mut out = y.to_bytes();
        out[31] |= x.is_negative() << 7;
        out
    }

    /// Decompresses a 32-byte RFC 8032 point; rejects non-canonical `y >= p` and invalid points.
    pub fn decode(bytes: &[u8; 32]) -> Option<Self> {
        let sign = bytes[31] >> 7;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y = Fe::from_bytes(&y_bytes);
        if !ct_eq_32(&y.to_bytes(), &y_bytes) {
            return None;
        }
        let y2 = y.square();
        let u = y2.sub(&Fe::ONE);
        let v = FE_D.mul(&y2).add(&Fe::ONE);
        let (is_sq, mut x) = Fe::sqrt_ratio_i(&u, &v);
        if is_sq == 0 || (x.is_zero() == 1 && sign == 1) {
            return None;
        }
        x = x.ct_neg(x.is_negative() ^ sign);
        Some(Self { x, y, z: Fe::ONE, t: x.mul(&y) })
    }

    /// Constant-time projective point equality without field inversion.
    #[inline]
    pub fn ct_eq(&self, rhs: &Self) -> bool {
        let x_eq = self.x.mul(&rhs.z).ct_eq(&rhs.x.mul(&self.z));
        let y_eq = self.y.mul(&rhs.z).ct_eq(&rhs.y.mul(&self.z));
        (x_eq & y_eq) == 1
    }
}

#[inline(always)]
fn double4(p: &ExtPoint) -> ExtPoint {
    p.to_proj().double().to_proj().double().to_proj().double().to_proj().double().to_ext()
}

#[inline]
fn ct_lookup(table: &[ExtPoint; 16], idx: u8) -> ExtPoint {
    let mut out = ExtPoint::identity();
    for i in 1u8..16 {
        let eq = (((i ^ idx) as u16).wrapping_sub(1) >> 15) as u8;
        out.ct_assign(&table[i as usize], eq);
    }
    out
}
