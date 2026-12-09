//! RFC 8439 Poly1305 radix-2^44 vectors, 4-block vs 1-block differential parity, and boundaries.

use super::from_hex_arr;
use crate::crypto::symmetric::chacha::poly1305::Poly1305;

#[test]
fn test_poly1305_rfc8439_streaming_and_empty() {
    let rfc_key = from_hex_arr::<32>(
        "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
    );
    let expected = from_hex_arr::<16>("a8061dc1305136c6c22b8baf0c0127a9");
    for &step in &[1usize, 3, 7, 15, 16, 17, 64] {
        let mut mac = Poly1305::new(&rfc_key);
        for chunk in b"Cryptographic Forum Research Group".chunks(step) {
            mac.update(chunk);
        }
        assert_eq!(mac.finalize(), expected, "streaming mismatch step={step}");
    }

    let mut empty_mac = Poly1305::new(&rfc_key);
    empty_mac.update(&[]);
    assert_eq!(&empty_mac.finalize()[..], &rfc_key[16..32]);
}

#[test]
fn test_poly1305_modulus_2p130_minus_5_boundaries() {
    let mut r1_key = [0u8; 32];
    r1_key[0] = 1;
    let cases: [([u8; 16], [u8; 16]); 4] = [
        (
            [0xfb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            [0xfa, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
        (
            [0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            [0u8; 16],
        ),
        (
            [0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        ([0xff; 16], [3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ];

    for (blk1, exp) in cases {
        let mut mac = Poly1305::new(&r1_key);
        mac.update(&blk1);
        mac.update(&[0xffu8; 16]);
        assert_eq!(mac.finalize(), exp);
    }

    let mut r2_key = [0xffu8; 32];
    r2_key[..16].fill(0);
    r2_key[0] = 2;
    let mut mac = Poly1305::new(&r2_key);
    mac.update(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(mac.finalize(), [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn test_poly1305_max_clamped_r_long_stream_parity() {
    let key = [0xffu8; 32];
    let msg: Vec<u8> = (0..4096).map(|i| ((i * 131 + 7) & 0xff) as u8).collect();
    let expected = Poly1305::mac_1x_oracle(&key, &msg);

    let mut oneshot = Poly1305::new(&key);
    oneshot.update(&msg);
    assert_eq!(oneshot.finalize(), expected, "4x oneshot vs 1x oracle mismatch");

    for &chunk_sz in &[1usize, 7, 16, 31, 63, 64, 65, 127, 128, 129, 513] {
        let mut mac = Poly1305::new(&key);
        for chunk in msg.chunks(chunk_sz) {
            mac.update(chunk);
        }
        assert_eq!(mac.finalize(), expected, "max-r stream mismatch chunk_sz={chunk_sz}");
    }
}

#[test]
fn test_poly1305_x4_vs_1x_scalar_parity_all_lengths() {
    let mut r1_key = [0u8; 32];
    r1_key[0] = 1;
    let keys: [[u8; 32]; 5] = [
        from_hex_arr::<32>("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"),
        [0xffu8; 32],
        [0x00u8; 32],
        r1_key,
        core::array::from_fn(|i| (i as u8).wrapping_mul(53).wrapping_add(17)),
    ];
    let buf: Vec<u8> = (0..4096).map(|i| ((i * 97 + 41) ^ (i >> 4)) as u8).collect();
    let extra_lens = [
        319usize, 320, 321, 511, 512, 513, 1023, 1024, 1025, 1407, 1408, 1409, 1424, 2048, 4095,
        4096,
    ];

    for (ki, key) in keys.iter().enumerate() {
        for len in (0usize..=260).chain(extra_lens.iter().copied()) {
            let msg = &buf[..len];
            let expected = Poly1305::mac_1x_oracle(key, msg);

            let mut mac = Poly1305::new(key);
            mac.update(msg);
            assert_eq!(mac.finalize(), expected, "4x vs 1x mismatch key={ki} len={len}");

            if len >= 64 {
                let mut split = Poly1305::new(key);
                let cut = (len / 3).max(1);
                split.update(&msg[..cut]);
                split.update(&msg[cut..]);
                assert_eq!(split.finalize(), expected, "4x split mismatch key={ki} len={len}");
            }
        }
    }
}
