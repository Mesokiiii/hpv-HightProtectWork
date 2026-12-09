//! Mathematical tests for ML-KEM-1024 arithmetic, NTT, compression, codecs, and sampling.

use super::super::ntt::poly_basemul_montgomery;
use super::super::params::{
    barrett_reduce, compress_d, csubq, montgomery_reduce, DU, DV, N, POLYVEC_BYTES,
    POLYVEC_COMP_D11_BYTES, POLY_COMP_D5_BYTES, Q,
};
use super::super::poly::Poly;
use super::super::polyvec::PolyVec;
use super::super::sample::{sample_ntt, sample_poly_cbd2};

#[test]
fn test_compress_d_exact_against_reference_division() {
    for d in [1u32, DV, DU] {
        let mask = (1u32 << d) - 1;
        for x in 0..(Q as u16) {
            let expected = ((((x as u32) << d) + 1664) / (Q as u32)) & mask;
            assert_eq!(compress_d(x, d) as u32, expected, "mismatch at d={d}, x={x}");
        }
    }
}

#[test]
fn test_barrett_and_montgomery_reduce() {
    for a in i16::MIN..=i16::MAX {
        let r = barrett_reduce(a);
        assert!(r >= -1664 && r <= 1664);
        assert_eq!(((r as i32) - (a as i32)).rem_euclid(Q as i32), 0);
        let c = csubq(r);
        assert!(c >= 0 && c < Q);
        assert_eq!(((c as i32) - (a as i32)).rem_euclid(Q as i32), 0);
    }
    // Check 1 * R -> 1 and 3329 -> 0
    assert_eq!(csubq(montgomery_reduce(65536)), 1);
    assert_eq!(montgomery_reduce(Q as i32), 0);
}

#[test]
fn test_ntt_inv_ntt_roundtrip() {
    let mut orig = Poly::zero();
    for i in 0..N {
        orig.0[i] = ((i * 37 + 13) % (Q as usize)) as i16;
    }
    let mut p = orig;
    p.ntt();
    p.inv_ntt();
    p.reduce();
    p.csubq();
    assert_eq!(p.0, orig.0);
}

#[test]
fn test_ntt_multiplication_matches_schoolbook_negacyclic() {
    let mut a = Poly::zero();
    let mut b = Poly::zero();
    for i in 0..N {
        a.0[i] = ((i * 19 + 5) % (Q as usize)) as i16;
        b.0[i] = ((i * 41 + 7) % (Q as usize)) as i16;
    }

    // Naive negacyclic schoolbook product in Z_q[X] / (X^256 + 1)
    let mut expected = [0i32; N];
    for i in 0..N {
        for j in 0..N {
            let prod = (a.0[i] as i32) * (b.0[j] as i32);
            if i + j < N {
                expected[i + j] += prod;
            } else {
                expected[i + j - N] -= prod;
            }
        }
    }

    let mut a_hat = a;
    let mut b_hat = b;
    a_hat.ntt();
    b_hat.ntt();
    let mut prod = Poly::zero();
    poly_basemul_montgomery(&mut prod.0, &a_hat.0, &b_hat.0);
    prod.reduce();
    prod.inv_ntt_tomont();
    prod.reduce();
    prod.csubq();

    for i in 0..N {
        assert_eq!(prod.0[i] as i32, expected[i].rem_euclid(Q as i32), "coeff {i}");
    }
}

#[test]
fn test_compress_decompress_d5_d11_and_12bit_roundtrip() {
    let mut p = Poly::zero();
    for i in 0..N {
        p.0[i] = ((i * 29 + 11) % (Q as usize)) as i16;
    }
    let mut buf5 = [0u8; POLY_COMP_D5_BYTES];
    p.compress_d5(&mut buf5);
    let rec5 = Poly::decompress_d5(&buf5);
    for i in 0..N {
        let diff = (p.0[i] - rec5.0[i]).rem_euclid(Q);
        let dist = diff.min(Q - diff);
        assert!(dist <= 53, "d=5 error {dist} exceeds bound at {i}");
    }

    let mut v = PolyVec::zero();
    for k in 0..4 {
        for i in 0..N {
            v.0[k].0[i] = (((k + 1) * 97 + i * 17) % (Q as usize)) as i16;
        }
    }
    let mut buf11 = [0u8; POLYVEC_COMP_D11_BYTES];
    v.compress_d11(&mut buf11);
    let rec11 = PolyVec::decompress_d11(&buf11);
    for k in 0..4 {
        for i in 0..N {
            let diff = (v.0[k].0[i] - rec11.0[k].0[i]).rem_euclid(Q);
            let dist = diff.min(Q - diff);
            assert!(dist <= 1, "d=11 error {dist} exceeds 1 at ({k},{i})");
        }
    }

    let mut buf12 = [0u8; POLYVEC_BYTES];
    v.to_bytes_12(&mut buf12);
    let dec12 = PolyVec::from_bytes_12_checked(&buf12).expect("valid 12-bit vector");
    assert_eq!(dec12, v);
}

#[test]
fn test_msg_roundtrip_and_sampling_bounds() {
    let msg = [0xA5u8; 32];
    let poly = Poly::from_msg(&msg);
    assert_eq!(poly.to_msg(), msg);

    let prf = [0x5Au8; 128];
    let cbd = sample_poly_cbd2(&prf);
    for &c in &cbd.0 {
        assert!((-2..=2).contains(&c));
    }

    let ntt_poly = sample_ntt(&[0x42u8; 32], 1, 2);
    for &c in &ntt_poly.0 {
        assert!((0..Q).contains(&c));
    }
}
