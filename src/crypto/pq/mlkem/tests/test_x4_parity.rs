//! Differential parity tests proving 4-way SHAKE sampling and full AVX2 ML-KEM-1024
//! produce byte-for-byte identical outputs to pure scalar FIPS 203.

use crate::crypto::hash::keccak::sha3::sha3_512;

use super::super::indcpa::{kpke_decrypt, kpke_encrypt, kpke_keygen};
use super::super::ntt::{inv_ntt_scaled_scalar, ntt_scalar};
use super::super::params::{
    barrett_reduce, fqmul, INV_NTT_TOMONT_SCALE, K, MONT_SQ, N, POLYVEC_BYTES,
    POLYVEC_COMP_D11_BYTES, POLY_COMP_D5_BYTES,
};
use super::super::poly::Poly;
use super::super::polyvec::PolyVec;
use super::super::sample::{sample_cbd2_prf, sample_cbd2_vec, sample_ntt, sample_ntt_x4};

fn sample_cbd2_vec_scalar(seed: &[u8; 32], nonce_offset: u8) -> PolyVec {
    let mut v = PolyVec::zero();
    for i in 0..K {
        v.0[i] = sample_cbd2_prf(seed, nonce_offset + (i as u8));
    }
    v
}

#[test]
fn test_sample_ntt_x4_and_cbd2_vec_parity() {
    for round in 0u8..12 {
        let rho = [0x31u8.wrapping_add(round.wrapping_mul(19)); 32];
        let row_coords = [(0, round), (1, round), (2, round), (3, round)];
        let row_x4 = sample_ntt_x4(&rho, row_coords);
        for j in 0..K {
            assert_eq!(row_x4.0[j], sample_ntt(&rho, row_coords[j].0, row_coords[j].1));
        }

        let col_coords = [(round, 0), (round, 1), (round, 2), (round, 3)];
        let col_x4 = sample_ntt_x4(&rho, col_coords);
        for j in 0..K {
            assert_eq!(col_x4.0[j], sample_ntt(&rho, col_coords[j].0, col_coords[j].1));
        }

        assert_eq!(sample_cbd2_vec(&rho, 0), sample_cbd2_vec_scalar(&rho, 0));
        assert_eq!(sample_cbd2_vec(&rho, K as u8), sample_cbd2_vec_scalar(&rho, K as u8));
    }
}

#[test]
fn test_full_kpke_scalar_vs_accelerated_byte_parity() {
    let d = [0x5Au8; 32];
    let msg = [0xC3u8; 32];
    let coins = [0x96u8; 32];

    let (ek_fast, dk_fast) = kpke_keygen(&d);
    let ct_fast = kpke_encrypt(&ek_fast, &msg, &coins);
    assert_eq!(kpke_decrypt(&dk_fast, &ct_fast), msg);

    // Pure scalar FIPS 203 K-PKE.KeyGen reference.
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(&d);
    g_in[32] = K as u8;
    let g_out = sha3_512(&g_in);
    let rho: [u8; 32] = g_out[..32].try_into().unwrap();
    let sigma: [u8; 32] = g_out[32..].try_into().unwrap();

    let mut s = sample_cbd2_vec_scalar(&sigma, 0);
    let mut e = sample_cbd2_vec_scalar(&sigma, K as u8);
    for p in s.0.iter_mut().chain(e.0.iter_mut()) {
        ntt_scalar(&mut p.0);
    }

    let mut t_hat = PolyVec::zero();
    for i in 0..K {
        let mut row = PolyVec::zero();
        for j in 0..K {
            row.0[j] = sample_ntt(&rho, j as u8, i as u8);
        }
        let mut ti = PolyVec::pointwise_acc_scalar(&row, &s);
        for c in ti.0.iter_mut() {
            *c = fqmul(*c, MONT_SQ);
        }
        for j in 0..N {
            ti.0[j] = barrett_reduce(ti.0[j] + e.0[i].0[j]);
        }
        t_hat.0[i] = ti;
    }

    let mut ek_sca = [0u8; POLYVEC_BYTES + 32];
    t_hat.to_bytes_12((&mut ek_sca[..POLYVEC_BYTES]).try_into().unwrap());
    ek_sca[POLYVEC_BYTES..].copy_from_slice(&rho);
    let mut dk_sca = [0u8; POLYVEC_BYTES];
    s.to_bytes_12(&mut dk_sca);
    assert_eq!(ek_fast, ek_sca, "kpke_keygen ek mismatch vs scalar");
    assert_eq!(dk_fast, dk_sca, "kpke_keygen dk mismatch vs scalar");

    // Pure scalar FIPS 203 K-PKE.Encrypt reference.
    let mut y = sample_cbd2_vec_scalar(&coins, 0);
    let e1 = sample_cbd2_vec_scalar(&coins, K as u8);
    let e2 = sample_cbd2_prf(&coins, (2 * K) as u8);
    for p in y.0.iter_mut() {
        ntt_scalar(&mut p.0);
    }

    let mut u = PolyVec::zero();
    for i in 0..K {
        let mut at = PolyVec::zero();
        for j in 0..K {
            at.0[j] = sample_ntt(&rho, i as u8, j as u8);
        }
        let mut ui = PolyVec::pointwise_acc_scalar(&at, &y);
        inv_ntt_scaled_scalar(&mut ui.0, INV_NTT_TOMONT_SCALE);
        for j in 0..N {
            ui.0[j] = barrett_reduce(ui.0[j] + e1.0[i].0[j]);
        }
        u.0[i] = ui;
    }

    let mut v = PolyVec::pointwise_acc_scalar(&t_hat, &y);
    inv_ntt_scaled_scalar(&mut v.0, INV_NTT_TOMONT_SCALE);
    let mu = Poly::from_msg(&msg);
    for j in 0..N {
        v.0[j] = barrett_reduce(v.0[j] + e2.0[j] + mu.0[j]);
    }

    let mut ct_sca = [0u8; POLYVEC_COMP_D11_BYTES + POLY_COMP_D5_BYTES];
    u.compress_d11((&mut ct_sca[..POLYVEC_COMP_D11_BYTES]).try_into().unwrap());
    v.compress_d5((&mut ct_sca[POLYVEC_COMP_D11_BYTES..]).try_into().unwrap());
    assert_eq!(ct_fast, ct_sca, "kpke_encrypt ct mismatch vs scalar");
}
