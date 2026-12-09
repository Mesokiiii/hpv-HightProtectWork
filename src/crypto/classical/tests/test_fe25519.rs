//! Constant-time GF(2^255 - 19) field arithmetic unit tests.

use crate::crypto::classical::fe25519::{sqrt_ratio_i, Fe};

use super::hex32;

#[test]
fn canonical_reduction_boundaries() {
    // p = 2^255 - 19 -> 0
    let p_bytes = hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    assert_eq!(Fe::from_bytes(&p_bytes).to_bytes(), [0u8; 32]);
    assert_eq!(Fe::from_bytes(&p_bytes).is_zero(), 1);

    // p + 1 -> 1
    let p_plus_1 = hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    assert_eq!(Fe::from_bytes(&p_plus_1), Fe::ONE);

    // 2^255 - 1 = p + 18 -> 18
    let max_255 = hex32("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    assert_eq!(Fe::from_bytes(&max_255), Fe::from_u64(18));

    // Bit 255 must be masked on decode (0x80 in byte 31 ignored).
    let with_hi_bit = hex32("0900000000000000000000000000000000000000000000000000000000000080");
    assert_eq!(Fe::from_bytes(&with_hi_bit), Fe::from_u64(9));
}

#[test]
fn field_ring_identities_and_invert() {
    let a = Fe::from_bytes(&hex32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let b = Fe::from_bytes(&hex32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));

    // Additive & multiplicative identities and distributivity.
    assert_eq!(a.add(&a.neg()), Fe::ZERO);
    assert_eq!(a.sub(&b).add(&b), a);
    assert_eq!(a.mul(&b), b.mul(&a));
    assert_eq!(a.square(), a.mul(&a));
    assert_eq!(a.square2(), a.square().add(&a.square()));
    assert_eq!(a.mul_small(121_665), a.mul(&Fe::from_u64(121_665)));

    // Fermat inversion: a * a^-1 == 1, 0^-1 == 0.
    assert_eq!(a.mul(&a.invert()), Fe::ONE);
    assert_eq!(b.mul(&b.invert()), Fe::ONE);
    assert_eq!(Fe::ZERO.invert(), Fe::ZERO);

    // SQRT_M1^2 == -1 (mod p).
    assert_eq!(Fe::SQRT_M1.square(), Fe::ONE.neg());
}

#[test]
fn sqrt_ratio_i_squares_nonsquares_and_zeros() {
    // 4 / 1 = 4 -> square, root = 2 (even / non-negative).
    let (ok, r) = sqrt_ratio_i(&Fe::from_u64(4), &Fe::ONE);
    assert_eq!(ok, 1);
    assert_eq!(r, Fe::from_u64(2));
    assert_eq!(r.is_negative(), 0);

    // 9 / 4 -> square, r^2 * 4 == 9, non-negative.
    let (ok, r) = Fe::sqrt_ratio_i(&Fe::from_u64(9), &Fe::from_u64(4));
    assert_eq!(ok, 1);
    assert_eq!(r.square().mul(&Fe::from_u64(4)), Fe::from_u64(9));
    assert_eq!(r.is_negative(), 0);

    // 2 / 1 is a non-square mod 2^255 - 19 (p == 5 mod 8), so r^2 == 2 * i.
    let (ok, r) = sqrt_ratio_i(&Fe::from_u64(2), &Fe::ONE);
    assert_eq!(ok, 0);
    assert_eq!(r.square(), Fe::from_u64(2).mul(&Fe::SQRT_M1));
    assert_eq!(r.is_negative(), 0);

    // Non-trivial random square: u = x^2 * v.
    let x = Fe::from_bytes(&hex32(
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
    ));
    let v = Fe::from_bytes(&hex32(
        "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079",
    ));
    let u = x.square().mul(&v);
    let (ok, r) = sqrt_ratio_i(&u, &v);
    assert_eq!(ok, 1);
    assert_eq!(r.square().mul(&v), u);
    assert_eq!(r.is_negative(), 0);

    // Edge cases: u == 0 and v == 0.
    assert_eq!(sqrt_ratio_i(&Fe::ZERO, &v), (1, Fe::ZERO));
    assert_eq!(sqrt_ratio_i(&Fe::ZERO, &Fe::ZERO), (1, Fe::ZERO));
    assert_eq!(sqrt_ratio_i(&Fe::ONE, &Fe::ZERO), (0, Fe::ZERO));
}

#[test]
fn constant_time_swap_select_and_predicates() {
    let orig_a = Fe::from_u64(42);
    let orig_b = Fe::from_u64(99);
    let mut a = orig_a;
    let mut b = orig_b;

    a.ct_swap(&mut b, 0);
    assert_eq!(a, orig_a);
    assert_eq!(b, orig_b);

    a.ct_swap(&mut b, 1);
    assert_eq!(a, orig_b);
    assert_eq!(b, orig_a);

    assert_eq!(orig_a.ct_select(&orig_b, 0), orig_a);
    assert_eq!(orig_a.ct_select(&orig_b, 1), orig_b);
    assert_eq!(orig_a.ct_neg(0), orig_a);
    assert_eq!(orig_a.ct_neg(1), orig_a.neg());

    assert_eq!(Fe::ZERO.is_zero(), 1);
    assert_eq!(Fe::ONE.is_zero(), 0);
    assert_eq!(Fe::ZERO.is_negative(), 0);
    assert_eq!(Fe::ONE.is_negative(), 1);
    assert_eq!(Fe::from_u64(2).is_negative(), 0);
    assert_eq!(Fe::ONE.neg().is_negative(), 0); // p - 1 = 2^255 - 20 is even.
}
