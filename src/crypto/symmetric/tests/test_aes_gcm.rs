//! Official FIPS 197 & NIST SP 800-38D AES-256-GCM test vectors + S-Box & tamper tests.

use super::{from_hex, from_hex_arr};
use crate::crypto::symmetric::aes::gcm::Aes256Gcm;
use crate::crypto::symmetric::aes::ghash::Ghash;
use crate::crypto::symmetric::aes::keysched::{aes256_encrypt_block, expand_key_256};
use crate::crypto::symmetric::aes::sbox::{sbox_ct, sub_bytes_ct};
use crate::crypto::symmetric::AeadError;

#[test]
fn test_sbox_ct_correctness_and_bijection() {
    // Known FIPS 197 Table 7 S-Box entries
    assert_eq!(sbox_ct(0x00), 0x63);
    assert_eq!(sbox_ct(0x01), 0x7c);
    assert_eq!(sbox_ct(0x02), 0x77);
    assert_eq!(sbox_ct(0x52), 0x00);
    assert_eq!(sbox_ct(0x53), 0xed);
    assert_eq!(sbox_ct(0xff), 0x16);

    // Verify S-Box is a bijection across all 256 byte values and matches 16-lane sub_bytes_ct
    let mut seen = [false; 256];
    for chunk_idx in 0..16u8 {
        let mut block = [0u8; 16];
        for lane in 0..16 {
            block[lane] = chunk_idx * 16 + lane as u8;
        }
        let mut scalar = [0u8; 16];
        for lane in 0..16 {
            let y = sbox_ct(block[lane]);
            scalar[lane] = y;
            assert!(!seen[y as usize], "duplicate S-Box output");
            seen[y as usize] = true;
        }
        sub_bytes_ct(&mut block);
        assert_eq!(block, scalar);
    }
    assert!(seen.iter().all(|&v| v));
}

#[test]
fn test_aes256_block_fips197() {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = i as u8;
    }
    let pt = from_hex_arr::<16>("00112233445566778899aabbccddeeff");
    let expected = from_hex_arr::<16>("8ea2b7ca516745bfeafc49904b496089");
    let rk = expand_key_256(&key);
    assert_eq!(aes256_encrypt_block(rk.round_keys(), &pt), expected);
}

#[test]
fn test_aes256_gcm_nist_tc13_and_tc14() {
    let iv = [0u8; 12];
    for gcm in [Aes256Gcm::new(&[0u8; 32]), Aes256Gcm::new_scalar(&[0u8; 32])] {
        // NIST SP 800-38D Test Case 13: empty PT, empty AAD
        let mut empty = [0u8; 0];
        let tag13 = gcm.seal_in_place(&iv, &[], &mut empty);
        assert_eq!(tag13, from_hex_arr::<16>("530f8afbc74536b9a963b4f1c4cb738b"));
        gcm.open_in_place(&iv, &[], &mut empty, &tag13).unwrap();

        // NIST SP 800-38D Test Case 14: 16 zero bytes PT, empty AAD
        let mut buf14 = [0u8; 16];
        let tag14 = gcm.seal_in_place(&iv, &[], &mut buf14);
        assert_eq!(buf14, from_hex_arr::<16>("cea7403d4d606b6e074ec5d3baf39d18"));
        assert_eq!(tag14, from_hex_arr::<16>("d0d1c8a799996bf0265b98b5d48ab919"));
        gcm.open_in_place(&iv, &[], &mut buf14, &tag14).unwrap();
        assert_eq!(buf14, [0u8; 16]);
    }
}

#[test]
fn test_aes256_gcm_nist_tc15_and_tc16() {
    let key = from_hex_arr::<32>(
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
    );
    let iv = from_hex_arr::<12>("cafebabefacedbaddecaf888");
    let pt15 = from_hex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
    );
    let exp_ct15 = from_hex(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
         8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
    );
    let aad16 = from_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let pt16 = from_hex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let exp_ct16 = from_hex(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
         8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
    );
    for gcm in [Aes256Gcm::new(&key), Aes256Gcm::new_scalar(&key)] {
        // Test Case 15: 64-byte PT, empty AAD
        let mut buf15 = pt15.clone();
        let tag15 = gcm.seal_in_place(&iv, &[], &mut buf15);
        assert_eq!(buf15, exp_ct15);
        assert_eq!(tag15, from_hex_arr::<16>("b094dac5d93471bdec1a502270e3cc6c"));
        gcm.open_in_place(&iv, &[], &mut buf15, &tag15).unwrap();
        assert_eq!(buf15, pt15);

        // Test Case 16: 60-byte PT + 20-byte AAD (both non-block-aligned)
        let mut buf16 = pt16.clone();
        let tag16 = gcm.seal_in_place(&iv, &aad16, &mut buf16);
        assert_eq!(buf16, exp_ct16);
        assert_eq!(tag16, from_hex_arr::<16>("76fc6ece0f4e1768cddf8853bb2d551b"));
        gcm.open_in_place(&iv, &aad16, &mut buf16, &tag16).unwrap();
        assert_eq!(buf16, pt16);
    }
}

#[test]
fn test_ghash_streaming_and_tamper_zeroize() {
    let h = from_hex_arr::<16>("dc95c078a2408989ad48a21492842087");
    let msg = b"streaming ghash consistency check payload";
    let mut oneshot = Ghash::new(h);
    oneshot.update(msg);
    let mut streamed = Ghash::new(h);
    for c in msg.chunks(7) {
        streamed.update(c);
    }
    assert_eq!(oneshot.finalize(), streamed.finalize());

    let gcm = Aes256Gcm::new(&[0x99u8; 32]);
    let iv = [0x11u8; 12];
    let aad = b"gcm-header";
    let mut ct = b"confidential tunnel frame bytes".to_vec();
    let tag = gcm.seal_in_place(&iv, aad, &mut ct);

    let mut bad_tag = tag;
    bad_tag[0] ^= 0x04;
    let mut attempt = ct.clone();
    assert_eq!(gcm.open_in_place(&iv, aad, &mut attempt, &bad_tag), Err(AeadError::AuthFailed));
    assert!(attempt.iter().all(|&b| b == 0));

    let mut attempt2 = ct;
    attempt2[5] ^= 0x01;
    assert_eq!(gcm.open_in_place(&iv, aad, &mut attempt2, &tag), Err(AeadError::AuthFailed));
    assert!(attempt2.iter().all(|&b| b == 0));
}
