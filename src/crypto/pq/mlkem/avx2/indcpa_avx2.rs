//! Fused AVX2 K-PKE KeyGen, Encrypt, and Decrypt inner loops (`k = 4`).
//!
//! Keeps `acc -> tomont/inv_ntt_lazy -> add/sub -> pack12/compress` inside a single
//! `#[target_feature(enable = "avx2")]` region so LLVM eliminates `vzeroupper` stalls
//! and avoids intermediate `PolyVec` stack buffers (`t_hat`, `u`).

use crate::lowlevel::memory::Zeroize;

use super::super::params::{
    EK_BYTES, K, POLY_BYTES, POLY_COMP_D11_BYTES, POLY_COMP_D5_BYTES,
};
use super::super::poly::Poly;
use super::super::polyvec::{chunk_mut, PolyVec};
use super::super::sample::sample_ntt_x4_into;
use super::acc_avx2::{polyvec_pointwise_acc_precomp_avx2, polyvec_precomp_b_avx2};
use super::codec_avx2::poly_compress_d5_avx2;
use super::codec_d11_avx2::poly_compress_d11_avx2;
use super::inv_ntt_avx2::inv_ntt_tomont_lazy_avx2;
use super::msg_avx2::poly_to_msg_avx2;
use super::pack12_avx2::poly_to_bytes_12_avx2;
use super::poly_avx2::{poly_add_avx2, poly_sub_avx2, poly_tomont_avx2};

/// AVX2 `K-PKE.KeyGen` matrix-vector rows: streams `A * s + e` directly into `ek_pke`.
#[target_feature(enable = "avx2")]
pub unsafe fn kpke_keygen_rows_avx2(
    rho: &[u8; 32],
    s: &PolyVec,
    e: &PolyVec,
    ek_pke: &mut [u8; EK_BYTES],
) {
    let (mut s_mod, mut s_swap) = polyvec_precomp_b_avx2(s);
    let mut a_row = PolyVec::zero();
    let mut ti = Poly::zero();

    for i in 0..K {
        let row = i as u8;
        sample_ntt_x4_into(rho, [(0, row), (1, row), (2, row), (3, row)], &mut a_row);
        polyvec_pointwise_acc_precomp_avx2(&a_row, &s_mod, &s_swap, &mut ti.0);
        poly_tomont_avx2(&mut ti.0);
        poly_add_avx2(&mut ti.0, &e.0[i].0);
        poly_to_bytes_12_avx2(&ti.0, chunk_mut::<POLY_BYTES>(ek_pke, i));
    }

    s_mod.zeroize();
    s_swap.zeroize();
    ti.zeroize();
}

/// AVX2 `K-PKE.Encrypt` matrix-vector rows + `v`: streams `u` -> `c1` and `v` -> `c2`.
#[target_feature(enable = "avx2")]
#[allow(clippy::too_many_arguments)]
pub unsafe fn kpke_encrypt_rows_avx2(
    t_hat: &PolyVec,
    rho: &[u8; 32],
    y: &PolyVec,
    e1: &PolyVec,
    e2: &Poly,
    mu: &Poly,
    c1: &mut [u8],
    c2: &mut [u8; POLY_COMP_D5_BYTES],
) {
    let (mut y_mod, mut y_swap) = polyvec_precomp_b_avx2(y);
    let mut at_row = PolyVec::zero();
    let mut poly = Poly::zero();

    for i in 0..K {
        let col = i as u8;
        sample_ntt_x4_into(rho, [(col, 0), (col, 1), (col, 2), (col, 3)], &mut at_row);
        polyvec_pointwise_acc_precomp_avx2(&at_row, &y_mod, &y_swap, &mut poly.0);
        inv_ntt_tomont_lazy_avx2(&mut poly.0);
        poly_add_avx2(&mut poly.0, &e1.0[i].0);
        poly_compress_d11_avx2(&poly.0, chunk_mut::<POLY_COMP_D11_BYTES>(c1, i));
    }

    polyvec_pointwise_acc_precomp_avx2(t_hat, &y_mod, &y_swap, &mut poly.0);
    inv_ntt_tomont_lazy_avx2(&mut poly.0);
    poly_add_avx2(&mut poly.0, &e2.0);
    poly_add_avx2(&mut poly.0, &mu.0);
    poly_compress_d5_avx2(&poly.0, c2);

    y_mod.zeroize();
    y_swap.zeroize();
    poly.zeroize();
}

/// AVX2 `K-PKE.Decrypt` fused tail: `inv_ntt_tomont_lazy(mp)`, `v -= mp`, `to_msg(v)`.
#[target_feature(enable = "avx2")]
pub unsafe fn kpke_decrypt_tail_avx2(v: &mut Poly, mp: &mut Poly) -> [u8; 32] {
    inv_ntt_tomont_lazy_avx2(&mut mp.0);
    poly_sub_avx2(&mut v.0, &mp.0);
    poly_to_msg_avx2(&v.0)
}
