//! RFC 7748 X25519 test vectors and low-order point rejection tests.

use crate::crypto::classical::x25519::{
    x25519_base, x25519_scalarmult, X25519Error, X25519Public, X25519Secret,
};

use super::hex32;

#[test]
fn rfc7748_section_5_2_vectors() {
    // Vector 1.
    let s1 = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    let u1 = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    let e1 = hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    assert_eq!(x25519_scalarmult(&s1, &u1), e1);

    // High bit 255 of u-coordinate must be masked and yield identical output.
    let mut u1_hi = u1;
    u1_hi[31] |= 0x80;
    assert_eq!(x25519_scalarmult(&s1, &u1_hi), e1);

    // Vector 2.
    let s2 = hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
    let u2 = hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
    let e2 = hex32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    assert_eq!(x25519_scalarmult(&s2, &u2), e2);
}

#[test]
fn rfc7748_section_5_2_iterated_1000() {
    let mut k = [0u8; 32];
    k[0] = 9;
    let mut u = k;

    let iter1 = x25519_scalarmult(&k, &u);
    assert_eq!(
        iter1,
        hex32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
    );
    assert_eq!(x25519_base(&k), iter1);

    u = k;
    k = iter1;
    for _ in 1..1000 {
        let next = x25519_scalarmult(&k, &u);
        u = k;
        k = next;
    }
    assert_eq!(
        k,
        hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
    );
}

#[test]
fn rfc7748_section_6_1_alice_bob_dh() {
    let alice_sk = X25519Secret::from_bytes(hex32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob_sk = X25519Secret::from_bytes(hex32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));

    let alice_pk = alice_sk.public_key();
    let bob_pk = bob_sk.public_key();
    assert_eq!(
        alice_pk.to_bytes(),
        hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob_pk.to_bytes(),
        hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );

    let expected_ss = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(alice_sk.diffie_hellman(&bob_pk), Ok(expected_ss));
    assert_eq!(bob_sk.diffie_hellman(&alice_pk), Ok(expected_ss));
}

#[test]
fn rejects_all_low_order_points_in_constant_time() {
    let sk = X25519Secret::from_bytes(hex32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));

    let low_order_points = [
        hex32("0000000000000000000000000000000000000000000000000000000000000000"),
        hex32("0100000000000000000000000000000000000000000000000000000000000000"),
        hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    ];

    for pt in low_order_points {
        let peer = X25519Public::from_bytes(pt);
        assert_eq!(sk.diffie_hellman(&peer), Err(X25519Error::LowOrderPoint));
    }
}
