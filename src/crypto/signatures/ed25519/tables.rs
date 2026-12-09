//! Lazily cached `AffineNiels` basepoint tables for Ed25519:
//! - 32x8 radix-16 signed-digit comb table for 100% constant-time `[s]B` (~5.7x faster)
//! - 32-entry odd-multiples `[1B, 3B, ..., 63B]` table for wNAF-7 public verification

use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};
use std::sync::OnceLock;
use crate::crypto::classical::fe25519::Fe;
use super::consts::FE_D2;
use super::coords::{AffineNiels, CachedPoint};
use super::point::ExtPoint;

#[repr(C, align(64))]
struct BaseCtTable {
    rows: [[AffineNiels; 8]; 32],
    top: AffineNiels,
}

static BASE_CT_TABLE: OnceLock<Box<BaseCtTable>> = OnceLock::new();
static BASE_NAF_TABLE: OnceLock<[AffineNiels; 32]> = OnceLock::new();

/// Converts a non-empty slice of non-zero-`Z` points to `AffineNiels` using 1 field inversion.
fn batch_to_affine_niels(pts: &[ExtPoint]) -> Vec<AffineNiels> {
    let n = pts.len();
    let mut prefix = Vec::with_capacity(n);
    prefix.push(pts[0].z);
    for i in 1..n {
        prefix.push(prefix[i - 1].mul(&pts[i].z));
    }
    let mut inv_acc = prefix[n - 1].invert();
    let mut out = vec![AffineNiels::identity(); n];
    for i in (1..n).rev() {
        let z_inv = inv_acc.mul(&prefix[i - 1]);
        inv_acc = inv_acc.mul(&pts[i].z);
        out[i] = to_niels(&pts[i], &z_inv);
    }
    out[0] = to_niels(&pts[0], &inv_acc);
    out
}

#[inline(always)]
fn to_niels(p: &ExtPoint, z_inv: &Fe) -> AffineNiels {
    let x = p.x.mul(z_inv);
    let y = p.y.mul(z_inv);
    AffineNiels { y_plus_x: y.add(&x), y_minus_x: y.sub(&x), xy2d: x.mul(&y).mul(&FE_D2) }
}

fn build_ct_table() -> Box<BaseCtTable> {
    let mut pts = vec![ExtPoint::identity(); 257];
    let mut base = ExtPoint::basepoint();
    for i in 0..32 {
        let base_c = CachedPoint::from_ext(&base);
        pts[i * 8] = base;
        for j in 1..8 {
            pts[i * 8 + j] = pts[i * 8 + j - 1].add_cached(&base_c).to_ext();
        }
        // `pts[i*8 + 7] == 8 * 256^i * B`; 5 doublings yield `256^(i + 1) * B`.
        let mut p = pts[i * 8 + 7].to_proj();
        for _ in 0..4 {
            p = p.double().to_proj();
        }
        base = p.double().to_ext();
    }
    pts[256] = base; // `2^256 * B` for arbitrary 256-bit scalar top carry.

    let niels = batch_to_affine_niels(&pts);
    let mut rows = [[AffineNiels::identity(); 8]; 32];
    for i in 0..32 {
        rows[i].copy_from_slice(&niels[i * 8..i * 8 + 8]);
    }
    Box::new(BaseCtTable { rows, top: niels[256] })
}

fn build_naf_table() -> [AffineNiels; 32] {
    let b = ExtPoint::basepoint();
    let b2 = CachedPoint::from_ext(&b.double());
    let mut pts = vec![ExtPoint::identity(); 32];
    pts[0] = b;
    for i in 1..32 {
        pts[i] = pts[i - 1].add_cached(&b2).to_ext();
    }
    let niels = batch_to_affine_niels(&pts);
    let mut out = [AffineNiels::identity(); 32];
    out.copy_from_slice(&niels);
    out
}

/// Returns cached odd multiples `[1B, 3B, ..., 63B]` in `AffineNiels` form (public verify).
#[inline]
pub(crate) fn base_naf_table() -> &'static [AffineNiels; 32] {
    BASE_NAF_TABLE.get_or_init(build_naf_table)
}

#[inline(always)]
fn ct_select_niels(row: &[AffineNiels; 8], digit: i8) -> AffineNiels {
    let mask = digit >> 7;
    let sign = (mask & 1) as u8;
    let abs_d = (digit ^ mask).wrapping_sub(mask) as u8;
    let mut out = AffineNiels::identity();
    for j in 0u8..8 {
        let eq = ((((j + 1) ^ abs_d) as u16).wrapping_sub(1) >> 15) as u8;
        out.ct_assign(&row[j as usize], eq);
    }
    out.ct_neg(sign)
}

/// Constant-time basepoint multiplication `[scalar] * B` for any 256-bit little-endian scalar.
pub fn scalarmult_base_ct(scalar: &[u8; 32]) -> ExtPoint {
    let tbl = BASE_CT_TABLE.get_or_init(build_ct_table);
    let mut e = [0i8; 64];
    for i in 0..32 {
        e[2 * i] = (scalar[i] & 0x0f) as i8;
        e[2 * i + 1] = (scalar[i] >> 4) as i8;
    }
    let mut carry: i8 = 0;
    for slot in e.iter_mut() {
        *slot += carry;
        carry = (*slot + 8) >> 4;
        *slot -= carry << 4;
    }

    let mut acc = ExtPoint::identity();
    for i in 0..31 {
        acc = acc.add_niels(&ct_select_niels(&tbl.rows[i], e[2 * i + 1])).to_ext();
    }
    let p = acc.add_niels(&ct_select_niels(&tbl.rows[31], e[63])).to_proj();
    acc = p.double().to_proj().double().to_proj().double().to_proj().double().to_ext();

    for i in 0..32 {
        acc = acc.add_niels(&ct_select_niels(&tbl.rows[i], e[2 * i])).to_ext();
    }
    let mut top = AffineNiels::identity();
    top.ct_assign(&tbl.top, carry as u8);
    acc = acc.add_niels(&top).to_ext();

    for slot in e.iter_mut() {
        unsafe { write_volatile(slot, 0) };
    }
    unsafe { write_volatile(&mut carry, 0) };
    compiler_fence(Ordering::SeqCst);
    acc
}
