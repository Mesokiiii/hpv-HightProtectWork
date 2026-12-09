//! Compile-time precomputed 32-byte-aligned AVX2 zeta and `zeta * QINV` tables.
//!
//! Every entry is derived deterministically at compile time from `params::ZETAS`
//! to guarantee exact correspondence with FIPS 203 scalar NTT, inverse NTT, and basemul.

use super::super::params::{QINV, ZETAS};

/// 32-byte-aligned 16-lane `i16` vector constant for aligned AVX2 loads.
#[repr(C, align(32))]
#[derive(Clone, Copy)]
pub(crate) struct Aligned16(pub [i16; 16]);

/// Multiplies every lane of an 8-vector table by `QINV` mod `2^16`.
const fn mul_qinv_table(src: &[Aligned16; 8]) -> [Aligned16; 8] {
    let mut out = [Aligned16([0; 16]); 8];
    let mut m = 0;
    while m < 8 {
        let mut j = 0;
        while j < 16 {
            out[m].0[j] = src[m].0[j].wrapping_mul(QINV);
            j += 1;
        }
        m += 1;
    }
    out
}

/// Forward NTT layer 5 (`len = 8`): `[Z[16+2m] x8 | Z[16+2m+1] x8]`.
const fn build_fwd_z5() -> [Aligned16; 8] {
    let mut t = [Aligned16([0; 16]); 8];
    let mut m = 0;
    while m < 8 {
        let z0 = ZETAS[16 + 2 * m];
        let z1 = ZETAS[16 + 2 * m + 1];
        t[m] = Aligned16([z0, z0, z0, z0, z0, z0, z0, z0, z1, z1, z1, z1, z1, z1, z1, z1]);
        m += 1;
    }
    t
}

/// Forward NTT layer 6 (`len = 4`): 4 qwords `[Z[32+4m+0..4]]`.
const fn build_fwd_z6() -> [Aligned16; 8] {
    let mut t = [Aligned16([0; 16]); 8];
    let mut m = 0;
    while m < 8 {
        let b = 32 + 4 * m;
        let (z0, z1, z2, z3) = (ZETAS[b], ZETAS[b + 1], ZETAS[b + 2], ZETAS[b + 3]);
        t[m] = Aligned16([z0, z0, z0, z0, z1, z1, z1, z1, z2, z2, z2, z2, z3, z3, z3, z3]);
        m += 1;
    }
    t
}

/// Forward NTT layer 7 (`len = 2`): 8 dwords in shufps order `[0, 2, 1, 3, 4, 6, 5, 7]`.
const fn build_fwd_z7() -> [Aligned16; 8] {
    let mut t = [Aligned16([0; 16]); 8];
    let mut m = 0;
    while m < 8 {
        let b = 64 + 8 * m;
        let (z0, z1, z2, z3) = (ZETAS[b], ZETAS[b + 1], ZETAS[b + 2], ZETAS[b + 3]);
        let (z4, z5, z6, z7) = (ZETAS[b + 4], ZETAS[b + 5], ZETAS[b + 6], ZETAS[b + 7]);
        t[m] = Aligned16([z0, z0, z2, z2, z1, z1, z3, z3, z4, z4, z6, z6, z5, z5, z7, z7]);
        m += 1;
    }
    t
}

/// Inverse NTT layer 1 (`len = 2`): 8 dwords in shufps order `[0, 1, 4, 5, 2, 3, 6, 7]`.
const fn build_inv_z1() -> [Aligned16; 8] {
    let mut t = [Aligned16([0; 16]); 8];
    let mut m = 0;
    while m < 8 {
        let b = 127 - 8 * m;
        let (z0, z1, z2, z3) = (ZETAS[b], ZETAS[b - 1], ZETAS[b - 2], ZETAS[b - 3]);
        let (z4, z5, z6, z7) = (ZETAS[b - 4], ZETAS[b - 5], ZETAS[b - 6], ZETAS[b - 7]);
        t[m] = Aligned16([z0, z0, z1, z1, z4, z4, z5, z5, z2, z2, z3, z3, z6, z6, z7, z7]);
        m += 1;
    }
    t
}

/// Inverse NTT layer 2 (`len = 4`): 4 qwords in unpack64 order `[0, 2, 1, 3]`.
const fn build_inv_z2() -> [Aligned16; 8] {
    let mut t = [Aligned16([0; 16]); 8];
    let mut m = 0;
    while m < 8 {
        let b = 63 - 4 * m;
        let (z0, z1, z2, z3) = (ZETAS[b], ZETAS[b - 1], ZETAS[b - 2], ZETAS[b - 3]);
        t[m] = Aligned16([z0, z0, z0, z0, z2, z2, z2, z2, z1, z1, z1, z1, z3, z3, z3, z3]);
        m += 1;
    }
    t
}

/// Inverse NTT layer 3 (`len = 8`): `[Z[31-2m] x8 | Z[31-2m-1] x8]`.
const fn build_inv_z3() -> [Aligned16; 8] {
    let mut t = [Aligned16([0; 16]); 8];
    let mut m = 0;
    while m < 8 {
        let z0 = ZETAS[31 - 2 * m];
        let z1 = ZETAS[30 - 2 * m];
        t[m] = Aligned16([z0, z0, z0, z0, z0, z0, z0, z0, z1, z1, z1, z1, z1, z1, z1, z1]);
        m += 1;
    }
    t
}

/// Basemul zetas in de-interleaved `a_even` order per 32-coeff chunk `c in 0..8`.
const fn build_basemul_z() -> [Aligned16; 8] {
    let mut t = [Aligned16([0; 16]); 8];
    let mut c = 0;
    while c < 8 {
        let b = 64 + 8 * c;
        let (z0, z1, z2, z3) = (ZETAS[b], ZETAS[b + 1], ZETAS[b + 2], ZETAS[b + 3]);
        let (z4, z5, z6, z7) = (ZETAS[b + 4], ZETAS[b + 5], ZETAS[b + 6], ZETAS[b + 7]);
        t[c] = Aligned16([
            z0, -z0, z1, -z1, z4, -z4, z5, -z5, z2, -z2, z3, -z3, z6, -z6, z7, -z7,
        ]);
        c += 1;
    }
    t
}

pub(crate) static FWD_Z5: [Aligned16; 8] = build_fwd_z5();
pub(crate) static FWD_Z5_QINV: [Aligned16; 8] = mul_qinv_table(&FWD_Z5);
pub(crate) static FWD_Z6: [Aligned16; 8] = build_fwd_z6();
pub(crate) static FWD_Z6_QINV: [Aligned16; 8] = mul_qinv_table(&FWD_Z6);
pub(crate) static FWD_Z7: [Aligned16; 8] = build_fwd_z7();
pub(crate) static FWD_Z7_QINV: [Aligned16; 8] = mul_qinv_table(&FWD_Z7);

pub(crate) static INV_Z1: [Aligned16; 8] = build_inv_z1();
pub(crate) static INV_Z1_QINV: [Aligned16; 8] = mul_qinv_table(&INV_Z1);
pub(crate) static INV_Z2: [Aligned16; 8] = build_inv_z2();
pub(crate) static INV_Z2_QINV: [Aligned16; 8] = mul_qinv_table(&INV_Z2);
pub(crate) static INV_Z3: [Aligned16; 8] = build_inv_z3();
pub(crate) static INV_Z3_QINV: [Aligned16; 8] = mul_qinv_table(&INV_Z3);

pub(crate) static BASEMUL_Z: [Aligned16; 8] = build_basemul_z();
pub(crate) static BASEMUL_Z_QINV: [Aligned16; 8] = mul_qinv_table(&BASEMUL_Z);
