//! Auxiliary Ed25519 coordinate systems (`ProjPoint`, `CompletedPoint`, `CachedPoint`,
//! `AffineNiels`) for `4S+3M` doublings, `8M` cached additions, and `7M` mixed additions.

use crate::crypto::classical::fe25519::Fe;
use super::consts::FE_D2;
use super::point::ExtPoint;

/// Projective point `(X:Y:Z)` (`x=X/Z, y=Y/Z`); omits unused `T` during doubling chains.
#[derive(Copy, Clone, Debug)]
pub struct ProjPoint { pub x: Fe, pub y: Fe, pub z: Fe }

/// Completed point `(X:Y:Z:T)` representing `(X/Z, Y/T)` before final projection.
#[derive(Copy, Clone, Debug)]
pub struct CompletedPoint { pub x: Fe, pub y: Fe, pub z: Fe, pub t: Fe }

/// Precomputed projective point `(Y+X, Y-X, 2Z, 2d*T)` for `8M` complete additions.
#[derive(Copy, Clone, Debug)]
pub struct CachedPoint { pub y_plus_x: Fe, pub y_minus_x: Fe, pub z2: Fe, pub t2d: Fe }

/// Precomputed affine point `(y+x, y-x, 2d*x*y)` (`Z = 1`) for `7M` mixed additions.
#[derive(Copy, Clone, Debug)]
pub struct AffineNiels { pub y_plus_x: Fe, pub y_minus_x: Fe, pub xy2d: Fe }

impl ProjPoint {
    #[inline(always)]
    pub const fn identity() -> Self {
        Self { x: Fe::ZERO, y: Fe::ONE, z: Fe::ONE }
    }

    /// Dedicated twisted Edwards doubling (`dbl-2008-hwcd`, `a = -1`): `4S` to `CompletedPoint`.
    #[inline(always)]
    pub fn double(&self) -> CompletedPoint {
        let xx = self.x.square();
        let yy = self.y.square();
        let b = self.z.square2();
        let h = xx.add(&yy);
        let g = yy.sub(&xx);
        let f = b.sub(&g);
        let e = self.x.add(&self.y).square().sub(&h);
        CompletedPoint { x: e, y: h, z: g, t: f }
    }
}

impl CompletedPoint {
    /// Projects `(X/Z, Y/T)` to projective `(X*T, Y*Z, Z*T)` (`3M`, omits `T`).
    #[inline(always)]
    pub fn to_proj(&self) -> ProjPoint {
        ProjPoint { x: self.x.mul(&self.t), y: self.y.mul(&self.z), z: self.z.mul(&self.t) }
    }

    /// Projects `(X/Z, Y/T)` to extended `(X*T, Y*Z, Z*T, X*Y)` (`4M`).
    #[inline(always)]
    pub fn to_ext(&self) -> ExtPoint {
        ExtPoint {
            x: self.x.mul(&self.t),
            y: self.y.mul(&self.z),
            z: self.z.mul(&self.t),
            t: self.x.mul(&self.y),
        }
    }
}

impl CachedPoint {
    #[inline]
    pub fn from_ext(p: &ExtPoint) -> Self {
        Self {
            y_plus_x: p.y.add(&p.x),
            y_minus_x: p.y.sub(&p.x),
            z2: p.z.add(&p.z),
            t2d: p.t.mul(&FE_D2),
        }
    }
}

impl AffineNiels {
    #[inline(always)]
    pub const fn identity() -> Self {
        Self { y_plus_x: Fe::ONE, y_minus_x: Fe::ONE, xy2d: Fe::ZERO }
    }

    #[inline(always)]
    pub fn ct_assign(&mut self, other: &Self, choice: u8) {
        self.y_plus_x.ct_assign(&other.y_plus_x, choice);
        self.y_minus_x.ct_assign(&other.y_minus_x, choice);
        self.xy2d.ct_assign(&other.xy2d, choice);
    }

    /// Constant-time conditional negation (`(-x, y)` swaps `y+x`/`y-x` and negates `2d*x*y`).
    #[inline(always)]
    pub fn ct_neg(&self, choice: u8) -> Self {
        let mut out = *self;
        out.y_plus_x.ct_swap(&mut out.y_minus_x, choice);
        out.xy2d = out.xy2d.ct_neg(choice);
        out
    }
}

impl ExtPoint {
    #[inline(always)]
    pub(crate) fn add_cached(&self, rhs: &CachedPoint) -> CompletedPoint {
        let a = self.y.sub(&self.x).mul(&rhs.y_minus_x);
        let b = self.y.add(&self.x).mul(&rhs.y_plus_x);
        let c = self.t.mul(&rhs.t2d);
        let d = self.z.mul(&rhs.z2);
        CompletedPoint { x: b.sub(&a), y: b.add(&a), z: d.add(&c), t: d.sub(&c) }
    }

    #[inline(always)]
    pub(crate) fn sub_cached(&self, rhs: &CachedPoint) -> CompletedPoint {
        let a = self.y.sub(&self.x).mul(&rhs.y_plus_x);
        let b = self.y.add(&self.x).mul(&rhs.y_minus_x);
        let c = self.t.mul(&rhs.t2d);
        let d = self.z.mul(&rhs.z2);
        CompletedPoint { x: b.sub(&a), y: b.add(&a), z: d.sub(&c), t: d.add(&c) }
    }

    #[inline(always)]
    pub(crate) fn add_niels(&self, rhs: &AffineNiels) -> CompletedPoint {
        let a = self.y.sub(&self.x).mul(&rhs.y_minus_x);
        let b = self.y.add(&self.x).mul(&rhs.y_plus_x);
        let c = self.t.mul(&rhs.xy2d);
        let d = self.z.add(&self.z);
        CompletedPoint { x: b.sub(&a), y: b.add(&a), z: d.add(&c), t: d.sub(&c) }
    }

    #[inline(always)]
    pub(crate) fn sub_niels(&self, rhs: &AffineNiels) -> CompletedPoint {
        let a = self.y.sub(&self.x).mul(&rhs.y_plus_x);
        let b = self.y.add(&self.x).mul(&rhs.y_minus_x);
        let c = self.t.mul(&rhs.xy2d);
        let d = self.z.add(&self.z);
        CompletedPoint { x: b.sub(&a), y: b.add(&a), z: d.sub(&c), t: d.add(&c) }
    }
}
