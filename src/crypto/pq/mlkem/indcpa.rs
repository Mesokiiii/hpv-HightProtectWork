//! K-PKE component scheme (FIPS 203 Algorithms 13–15) for ML-KEM-1024 (`k = 4`).

use crate::crypto::hash::keccak::sha3::sha3_512;
use crate::lowlevel::memory::Zeroize;

use super::codec::{poly_compress_d11, poly_to_bytes_12};
use super::params::{
    CT_BYTES, EK_BYTES, K, POLYVEC_BYTES, POLYVEC_COMP_D11_BYTES, POLY_BYTES, POLY_COMP_D11_BYTES,
    POLY_COMP_D5_BYTES,
};
use super::poly::Poly;
use super::polyvec::{chunk_mut, PolyVec};
use super::sample::{sample_cbd2_prf, sample_cbd2_vec, sample_ntt_x4_into};

#[inline]
fn keygen_rows(rho: &[u8; 32], s: &PolyVec, e: &PolyVec, ek_pke: &mut [u8; EK_BYTES]) {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        unsafe { super::avx2::kpke_keygen_rows_avx2(rho, s, e, ek_pke) };
        return;
    }
    let mut a_row = PolyVec::zero();
    for i in 0..K {
        let row = i as u8;
        sample_ntt_x4_into(rho, [(0, row), (1, row), (2, row), (3, row)], &mut a_row);
        let mut ti = PolyVec::pointwise_acc_montgomery(&a_row, s);
        ti.to_mont();
        ti.add(&e.0[i]);
        poly_to_bytes_12(&ti, chunk_mut::<POLY_BYTES>(ek_pke, i));
        ti.zeroize();
    }
}

/// FIPS 203 Algorithm 13 (`K-PKE.KeyGen`) with domain separator `G(d || k)` (`k = 4`).
pub fn kpke_keygen(d: &[u8; 32]) -> ([u8; EK_BYTES], [u8; POLYVEC_BYTES]) {
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d);
    g_in[32] = K as u8;
    let mut g_out = sha3_512(&g_in);
    g_in.zeroize();

    let (mut rho, mut sigma) = ([0u8; 32], [0u8; 32]);
    rho.copy_from_slice(&g_out[..32]);
    sigma.copy_from_slice(&g_out[32..]);
    g_out.zeroize();

    let mut s = sample_cbd2_vec(&sigma, 0);
    let mut e = sample_cbd2_vec(&sigma, K as u8);
    sigma.zeroize();
    s.ntt();
    e.ntt();

    let mut ek_pke = [0u8; EK_BYTES];
    let mut dk_pke = [0u8; POLYVEC_BYTES];
    keygen_rows(&rho, &s, &e, &mut ek_pke);
    ek_pke[POLYVEC_BYTES..].copy_from_slice(&rho);
    s.to_bytes_12(&mut dk_pke);
    s.zeroize();
    e.zeroize();
    (ek_pke, dk_pke)
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn encrypt_rows(
    t_hat: &PolyVec, rho: &[u8; 32], y: &PolyVec, e1: &PolyVec,
    e2: &Poly, mu: &Poly, c1: &mut [u8], c2: &mut [u8; POLY_COMP_D5_BYTES],
) {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        unsafe { super::avx2::kpke_encrypt_rows_avx2(t_hat, rho, y, e1, e2, mu, c1, c2) };
        return;
    }
    let mut at_row = PolyVec::zero();
    for i in 0..K {
        let col = i as u8;
        sample_ntt_x4_into(rho, [(col, 0), (col, 1), (col, 2), (col, 3)], &mut at_row);
        let mut ui = PolyVec::pointwise_acc_montgomery(&at_row, y);
        ui.inv_ntt_tomont();
        ui.add(&e1.0[i]);
        poly_compress_d11(&ui, chunk_mut::<POLY_COMP_D11_BYTES>(c1, i));
        ui.zeroize();
    }
    let mut v = PolyVec::pointwise_acc_montgomery(t_hat, y);
    v.inv_ntt_tomont();
    v.add(e2);
    v.add(mu);
    v.compress_d5(c2);
    v.zeroize();
}

/// Internal `K-PKE.Encrypt` accepting a pre-decoded `t_hat` vector and `rho` seed.
pub(crate) fn kpke_encrypt_with_t(
    t_hat: &PolyVec, rho: &[u8; 32], msg: &[u8; 32], coins: &[u8; 32],
) -> [u8; CT_BYTES] {
    let mut y = sample_cbd2_vec(coins, 0);
    let mut e1 = sample_cbd2_vec(coins, K as u8);
    let mut e2 = sample_cbd2_prf(coins, (2 * K) as u8);
    let mut mu = Poly::from_msg(msg);
    y.ntt();

    let mut ct = [0u8; CT_BYTES];
    let (c1, c2) = ct.split_at_mut(POLYVEC_COMP_D11_BYTES);
    encrypt_rows(t_hat, rho, &y, &e1, &e2, &mu, c1, c2.try_into().unwrap());
    y.zeroize();
    e1.zeroize();
    e2.zeroize();
    mu.zeroize();
    ct
}

/// FIPS 203 Algorithm 14 (`K-PKE.Encrypt`).
pub fn kpke_encrypt(ek_pke: &[u8; EK_BYTES], msg: &[u8; 32], coins: &[u8; 32]) -> [u8; CT_BYTES] {
    let t_hat = PolyVec::from_bytes_12((&ek_pke[..POLYVEC_BYTES]).try_into().unwrap());
    let rho: &[u8; 32] = (&ek_pke[POLYVEC_BYTES..]).try_into().unwrap();
    kpke_encrypt_with_t(&t_hat, rho, msg, coins)
}

#[inline]
fn decrypt_tail(v: &mut Poly, mp: &mut Poly) -> [u8; 32] {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        return unsafe { super::avx2::kpke_decrypt_tail_avx2(v, mp) };
    }
    mp.inv_ntt_tomont();
    v.sub(mp);
    v.to_msg()
}

/// FIPS 203 Algorithm 15 (`K-PKE.Decrypt`).
pub fn kpke_decrypt(dk_pke: &[u8; POLYVEC_BYTES], ct: &[u8; CT_BYTES]) -> [u8; 32] {
    let c1: &[u8; POLYVEC_COMP_D11_BYTES] = (&ct[..POLYVEC_COMP_D11_BYTES]).try_into().unwrap();
    let c2: &[u8; POLY_COMP_D5_BYTES] = (&ct[POLYVEC_COMP_D11_BYTES..]).try_into().unwrap();
    let mut u = PolyVec::decompress_d11(c1);
    let mut v = Poly::decompress_d5(c2);
    let mut s_hat = PolyVec::from_bytes_12(dk_pke);

    u.ntt();
    let mut mp = PolyVec::pointwise_acc_montgomery(&s_hat, &u);
    let msg = decrypt_tail(&mut v, &mut mp);
    s_hat.zeroize();
    mp.zeroize();
    v.zeroize();
    msg
}
