//! Official RFC 8439 and draft-irtf-cfrg-xchacha test vectors + tamper rejection tests.

use super::{from_hex, from_hex_arr};
use crate::crypto::symmetric::chacha::aead::{
    chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place, open_in_place, seal_in_place,
};
use crate::crypto::symmetric::chacha::core::{chacha20_block, hchacha20, quarter_round};
use crate::crypto::symmetric::chacha::poly1305::Poly1305;
use crate::crypto::symmetric::chacha::xchacha::xchacha20_xor;
use crate::crypto::symmetric::AeadError;

#[test]
fn test_quarter_round_rfc8439() {
    let mut s = [0u32; 16];
    s[0] = 0x1111_1111; s[1] = 0x0102_0304; s[2] = 0x9b8d_6f43; s[3] = 0x0123_4567;
    quarter_round(&mut s, 0, 1, 2, 3);
    assert_eq!([s[0], s[1], s[2], s[3]], [0xea2a_92f4, 0xcb1c_f8ce, 0x4581_472e, 0x5881_c4bb]);
}

#[test]
fn test_chacha20_block_rfc8439() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce = from_hex_arr::<12>("000000090000004a00000000");
    let expected = from_hex(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
         d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
    );
    assert_eq!(&chacha20_block(&key, 1, &nonce)[..], &expected[..]);
}

#[test]
fn test_hchacha20_vector() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce16 = from_hex_arr::<16>("000000090000004a0000000031415927");
    let expected = from_hex_arr::<32>(
        "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc",
    );
    assert_eq!(hchacha20(&key, &nonce16), expected);
}

#[test]
fn test_poly1305_rfc8439_and_streaming() {
    let key = from_hex_arr::<32>(
        "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
    );
    let msg = b"Cryptographic Forum Research Group";
    let expected = from_hex_arr::<16>("a8061dc1305136c6c22b8baf0c0127a9");

    let mut oneshot = Poly1305::new(&key);
    oneshot.update(msg);
    assert_eq!(oneshot.finalize(), expected);

    let mut streamed = Poly1305::new(&key);
    for chunk in msg.chunks(5) {
        streamed.update(chunk);
    }
    assert_eq!(streamed.finalize(), expected);
}

#[test]
fn test_chacha20_poly1305_rfc8439() {
    let key = from_hex_arr::<32>(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    );
    let nonce = from_hex_arr::<12>("070000004041424344454647");
    let aad = from_hex("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = from_hex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    );
    let expected_tag = from_hex_arr::<16>("1ae10b594f09e26a7e902ecbd0600691");

    let mut buf = pt.to_vec();
    let tag = chacha20_poly1305_seal_in_place(&key, &nonce, &aad, &mut buf);
    assert_eq!(buf, expected_ct);
    assert_eq!(tag, expected_tag);

    chacha20_poly1305_open_in_place(&key, &nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(&buf[..], &pt[..]);
}

#[test]
fn test_xchacha20_poly1305_vector_and_stream() {
    let key = from_hex_arr::<32>(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    );
    let nonce = from_hex_arr::<24>("404142434445464748494a4b4c4d4e4f5051525354555657");
    let aad = from_hex("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = from_hex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
         731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
         2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
         21f9664c97637da9768812f615c68b13b52e",
    );
    let expected_tag = from_hex_arr::<16>("c0875924c1c7987947deafd8780acf49");

    let mut stream_buf = pt.to_vec();
    xchacha20_xor(&key, &nonce, 1, &mut stream_buf);
    assert_eq!(stream_buf, expected_ct);

    let mut buf = pt.to_vec();
    let tag = seal_in_place(&key, &nonce, &aad, &mut buf);
    assert_eq!(buf, expected_ct);
    assert_eq!(tag, expected_tag);

    open_in_place(&key, &nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(&buf[..], &pt[..]);
}

#[test]
fn test_xchacha_tamper_rejection_and_zeroize() {
    let key = [0x42u8; 32];
    let nonce = [0x24u8; 24];
    let aad = b"associated-header";
    let mut ct = b"top secret vpn packet payload!".to_vec();
    let tag = seal_in_place(&key, &nonce, aad, &mut ct);

    // Flip 1 bit in tag -> AuthFailed and buffer wiped
    let mut bad_tag = tag;
    bad_tag[15] ^= 0x01;
    let mut attempt = ct.clone();
    assert_eq!(open_in_place(&key, &nonce, aad, &mut attempt, &bad_tag), Err(AeadError::AuthFailed));
    assert!(attempt.iter().all(|&b| b == 0));

    // Flip 1 bit in ciphertext -> AuthFailed and buffer wiped
    let mut attempt2 = ct.clone();
    attempt2[0] ^= 0x80;
    assert_eq!(open_in_place(&key, &nonce, aad, &mut attempt2, &tag), Err(AeadError::AuthFailed));
    assert!(attempt2.iter().all(|&b| b == 0));

    // Wrong AAD -> AuthFailed and buffer wiped
    let mut attempt3 = ct;
    assert_eq!(open_in_place(&key, &nonce, b"wrong", &mut attempt3, &tag), Err(AeadError::AuthFailed));
    assert!(attempt3.iter().all(|&b| b == 0));
}
