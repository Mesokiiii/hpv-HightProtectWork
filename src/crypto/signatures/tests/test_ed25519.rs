//! RFC 8032 Ed25519 official test vectors 1, 2, 3, SHA-512 KAT, and forgery rejection tests.

use super::super::ed25519::{ops, scalar, sha512, Ed25519Public, Ed25519Secret, Ed25519Sig};

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let bytes = s.as_bytes();
    assert_eq!(bytes.len(), N * 2);
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = (bytes[2 * i] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[2 * i + 1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

#[test]
fn sha512_kat_abc() {
    let digest = sha512::sha512(&[b"abc"]);
    let expected: [u8; 64] = unhex(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
    assert_eq!(digest, expected);
    // Multi-slice concatenation must match single-slice digest.
    assert_eq!(sha512::sha512(&[b"a", b"b", b"c"]), expected);
}

#[test]
fn rfc8032_vector_1_empty() {
    let seed: [u8; 32] = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk_exp: [u8; 32] = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig_exp: [u8; 64] = unhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    let sk = Ed25519Secret::from_seed(&seed);
    let pk = sk.public_key();
    assert_eq!(pk.0, pk_exp);
    let sig = sk.sign(b"");
    assert_eq!(sig.0, sig_exp);
    assert!(ops::verify(&pk, b"", &sig));
}

#[test]
fn rfc8032_vector_2_one_byte() {
    let seed: [u8; 32] = unhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let pk_exp: [u8; 32] = unhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let sig_exp: [u8; 64] = unhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    let sk = Ed25519Secret::from_seed(&seed);
    let pk = sk.public_key();
    assert_eq!(pk.0, pk_exp);
    let sig = sk.sign(&[0x72]);
    assert_eq!(sig.0, sig_exp);
    assert!(ops::verify(&pk, &[0x72], &sig));
}

#[test]
fn rfc8032_vector_3_two_bytes() {
    let seed: [u8; 32] = unhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    let pk_exp: [u8; 32] = unhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    let sig_exp: [u8; 64] = unhex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    );
    let sk = Ed25519Secret::from_seed(&seed);
    let pk = sk.public_key();
    assert_eq!(pk.0, pk_exp);
    let sig = sk.sign(&[0xaf, 0x82]);
    assert_eq!(sig.0, sig_exp);
    assert!(ops::verify(&pk, &[0xaf, 0x82], &sig));
}

#[test]
fn ed25519_rejects_forged_and_non_canonical() {
    let sk = Ed25519Secret::from_seed(&[0x42u8; 32]);
    let pk = sk.public_key();
    let msg = b"new_hpw ipc challenge";
    let sig = sk.sign(msg);
    assert!(ops::verify(&pk, msg, &sig));

    // Wrong message fails.
    assert!(!ops::verify(&pk, b"new_hpw ipc challengE", &sig));

    // Flipped bit in R fails.
    let mut bad_r = sig;
    bad_r.0[0] ^= 0x01;
    assert!(!ops::verify(&pk, msg, &bad_r));

    // Flipped bit in S fails.
    let mut bad_s = sig;
    bad_s.0[63] ^= 0x01;
    assert!(!ops::verify(&pk, msg, &bad_s));

    // Non-canonical S == L fails.
    let l_bytes: [u8; 32] = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    assert!(!scalar::is_canonical(&l_bytes));
    let mut non_canon_s = sig;
    non_canon_s.0[32..].copy_from_slice(&l_bytes);
    assert!(!ops::verify(&pk, msg, &non_canon_s));

    // Non-canonical public key y == 2^255 - 19 fails.
    let mut bad_pk = [0xffu8; 32];
    bad_pk[0] = 0xed;
    bad_pk[31] = 0x7f;
    assert!(!ops::verify(&Ed25519Public(bad_pk), msg, &Ed25519Sig(sig.0)));
}

#[test]
fn ed25519_rejects_small_order_public_keys() {
    // Identity (0, 1): forged R = O, S = 0 satisfies [0]B - [k]O = O unless rejected.
    let mut id_pk = [0u8; 32];
    id_pk[0] = 1;
    let mut forged = [0u8; 64];
    forged[0] = 1;
    assert!(!ops::verify(&Ed25519Public(id_pk), b"any-msg", &Ed25519Sig(forged)));

    // Order-2 point (0, p - 1) and order-4 point (sqrt(-1), 0).
    let mut ord2 = [0xffu8; 32];
    ord2[0] = 0xec;
    ord2[31] = 0x7f;
    let ord4 = [0u8; 32];
    assert!(!ops::verify(&Ed25519Public(ord2), b"any-msg", &Ed25519Sig(forged)));
    assert!(!ops::verify(&Ed25519Public(ord4), b"any-msg", &Ed25519Sig(forged)));
}
