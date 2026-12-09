//! Official NIST SP 800-185 KMAC256 sample test vectors and streaming checks.

use super::to_hex;
use crate::crypto::hash::keccak::kmac::{
    kmac256, kmac256_32, kmac256_64, left_encode, right_encode, Kmac256,
};

#[test]
fn sp800_185_integer_encodings() {
    let (l0, n0) = left_encode(0);
    assert_eq!(&l0[..n0], &[1, 0]);
    let (l136, n136) = left_encode(136);
    assert_eq!(&l136[..n136], &[1, 136]);
    let (l256, n256) = left_encode(256);
    assert_eq!(&l256[..n256], &[2, 1, 0]);

    let (r0, rn0) = right_encode(0);
    assert_eq!(&r0[..rn0], &[0, 1]);
    let (r512, rn512) = right_encode(512);
    assert_eq!(&r512[..rn512], &[2, 0, 2]);
}

#[test]
fn kmac256_nist_sp800_185_vectors() {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = 0x40 + i as u8;
    }

    // NIST SP 800-185 KMAC256 Sample #4 (custom = "My Tagged Application", L = 512).
    let sample4 = kmac256_64(&key, b"My Tagged Application", &[0, 1, 2, 3]);
    assert_eq!(
        to_hex(&sample4),
        "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7\
         f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
    );

    // NIST SP 800-185 KMAC256 Sample #5 (empty custom, 200-byte message, L = 512).
    let mut msg200 = [0u8; 200];
    for (i, b) in msg200.iter_mut().enumerate() {
        *b = i as u8;
    }
    let sample5 = kmac256_64(&key, b"", &msg200);
    assert_eq!(
        to_hex(&sample5),
        "75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691\
         589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69"
    );

    // 32-byte tag + streaming consistency across block boundary.
    let tag32 = kmac256_32(&key, b"My Tagged Application", &[0, 1, 2, 3]);
    assert_eq!(
        to_hex(&tag32),
        "f2d95c33c9a201eb10c524b9084b4bacae0092f869122df7d7870b92c842e05b"
    );
    let mut out32 = [0u8; 32];
    kmac256(&key, b"My Tagged Application", &[0, 1, 2, 3], &mut out32);
    assert_eq!(out32, tag32);

    let mut mac = Kmac256::new(&key, b"");
    mac.update(&msg200[..77]);
    mac.update(&msg200[77..]);
    assert_eq!(mac.finalize_64(), sample5);
}
