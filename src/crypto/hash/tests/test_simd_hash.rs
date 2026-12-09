//! Differential parity tests for 5-NOT LC Keccak and 4-way AVX2 Keccak / SHAKE.

use crate::crypto::hash::keccak::shake_x4::{
    keccak_f1600_x4, shake256_x4, shake256_x4_fixed, Shake128X4,
};
use crate::crypto::hash::keccak::state::keccak_f1600_scalar;
use crate::crypto::hash::keccak::{
    keccak_f1600, sha3_256, sha3_512, shake128, shake256, Sha3_256, Sha3_512, Shake128,
};

fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len).map(|i| ((i % 251) as u8).wrapping_add(salt)).collect()
}

#[test]
fn keccak_f1600_x4_matches_four_scalar_permutations() {
    let mut states = [[0u64; 25]; 4];
    for k in 0..4 {
        for i in 0..25 {
            states[k][i] = ((k as u64 + 1) << 48)
                ^ ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        }
    }
    let mut expected = states;
    for st in &mut expected {
        keccak_f1600(st);
    }
    keccak_f1600_x4(&mut states);
    assert_eq!(states, expected);
}

#[test]
fn shake128_x4_fixed_and_general_match_scalar() {
    let mut in34 = [[0u8; 34]; 4];
    for k in 0..4 {
        for b in 0..32 { in34[k][b] = (b as u8).wrapping_mul(7).wrapping_add(k as u8); }
        in34[k][32] = k as u8;
        in34[k][33] = 3 - k as u8;
    }
    let mut xof4 = Shake128X4::absorb_fixed(&in34);
    let mut got = [[0u8; 672]; 4];
    let mut blk = [[0u8; 168]; 4];
    for b in 0..4 {
        xof4.squeeze_blocks(&mut blk);
        for k in 0..4 { got[k][b * 168..(b + 1) * 168].copy_from_slice(&blk[k]); }
    }
    for k in 0..4 {
        let mut exp = [0u8; 672];
        shake128(&in34[k], &mut exp);
        assert_eq!(got[k], exp);
    }

    let (v0, v1, v2, v3) = (pattern(0, 0), pattern(167, 1), pattern(168, 2), pattern(400, 3));
    let slices = [v0.as_slice(), v1.as_slice(), v2.as_slice(), v3.as_slice()];
    let mut g4 = Shake128X4::absorb_4(slices);
    let mut out_blk = [[0u8; 168]; 4];
    g4.squeeze_blocks(&mut out_blk);
    for k in 0..4 {
        let mut s = Shake128::new();
        s.update(slices[k]);
        let mut exp = [0u8; 168];
        s.squeeze(&mut exp);
        assert_eq!(out_blk[k], exp);
    }
}

#[test]
fn shake256_x4_and_fixed_match_scalar_all_sizes() {
    let mut in33 = [[0u8; 33]; 4];
    for k in 0..4 {
        for i in 0..32 { in33[k][i] = (i as u8) ^ ((k as u8) << 4); }
        in33[k][32] = k as u8;
    }
    let got128 = shake256_x4_fixed::<33, 128>(&in33);
    for k in 0..4 {
        let mut exp = [0u8; 128];
        shake256(&in33[k], &mut exp);
        assert_eq!(got128[k], exp);
    }

    let in71 = [[0x5Au8; 71], [0xA5u8; 71], [0x11u8; 71], [0xFEu8; 71]];
    let got71 = shake256_x4_fixed::<71, 32>(&in71);
    for k in 0..4 {
        let mut exp = [0u8; 32];
        shake256(&in71[k], &mut exp);
        assert_eq!(got71[k], exp);
    }

    let mut in2181 = [[0u8; 2181]; 4];
    for k in 0..4 {
        for i in 0..2181 { in2181[k][i] = ((i * 13 + k * 7) & 0xFF) as u8; }
    }
    let got2181 = shake256_x4_fixed::<2181, 32>(&in2181);
    for k in 0..4 {
        let mut exp = [0u8; 32];
        shake256(&in2181[k], &mut exp);
        assert_eq!(got2181[k], exp);
    }

    let (a, b, c, d) = (pattern(0, 0), pattern(135, 3), pattern(136, 5), pattern(300, 9));
    let inputs = [a.as_slice(), b.as_slice(), c.as_slice(), d.as_slice()];
    let got200 = shake256_x4::<200>(inputs);
    for k in 0..4 {
        let mut exp = [0u8; 200];
        shake256(inputs[k], &mut exp);
        assert_eq!(got200[k], exp);
    }
}

#[test]
fn keccak_bmi_matches_scalar_and_sha3_oneshot_streaming_parity() {
    for seed in 0..8u64 {
        let mut st = [0u64; 25];
        for i in 0..25 {
            st[i] = (seed.wrapping_add(1) << 40)
                ^ ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        }
        let mut expected = st;
        keccak_f1600_scalar(&mut expected);
        keccak_f1600_scalar(&mut expected);
        keccak_f1600(&mut st);
        keccak_f1600(&mut st);
        assert_eq!(st, expected);
    }

    for &len in &[0usize, 1, 71, 72, 73, 135, 136, 137, 200, 1408, 2048] {
        let msg = pattern(len, (len & 0xFF) as u8);
        let mut h256 = Sha3_256::new();
        let mut h512 = Sha3_512::new();
        for c in msg.chunks(17) {
            h256.update(c);
            h512.update(c);
        }
        assert_eq!(sha3_256(&msg), h256.finalize());
        assert_eq!(sha3_512(&msg), h512.finalize());
    }
}
