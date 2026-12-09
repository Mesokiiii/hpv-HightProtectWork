//! Differential parity tests proving AVX2 16-lane `i16` polynomial arithmetic,
//! forward/inverse NTT, basemul, and `pointwise_acc` match scalar FIPS 203 bit-for-bit.

#[cfg(target_arch = "x86_64")]
use super::super::avx2::{
    inv_ntt_avx2, inv_ntt_tomont_avx2, ntt_avx2, poly_add_avx2, poly_barrett_reduce_avx2,
    poly_basemul_avx2, poly_csubq_avx2, poly_sub_avx2, poly_tomont_avx2,
    polyvec_pointwise_acc_avx2,
};
#[cfg(target_arch = "x86_64")]
use super::super::ntt::{inv_ntt_scaled_scalar, ntt_scalar, poly_basemul_scalar};
#[cfg(target_arch = "x86_64")]
use super::super::params::{
    barrett_reduce, csubq, fqmul, INV_NTT_SCALE, INV_NTT_TOMONT_SCALE, K, MONT_SQ, N, Q,
};
#[cfg(target_arch = "x86_64")]
use super::super::polyvec::PolyVec;

#[cfg(target_arch = "x86_64")]
#[test]
fn test_avx2_poly_ops_exhaustive_parity() {
    if !crate::lowlevel::arch::cpu_features().avx2 {
        return;
    }

    // Exhaustively check all 65,536 i16 values for Barrett reduction and to_mont.
    for chunk in 0..256i32 {
        let mut src = [0i16; N];
        for j in 0..N {
            src[j] = (i16::MIN as i32 + chunk * 256 + j as i32) as i16;
        }
        let (mut avx_b, mut sca_b) = (src, src);
        unsafe { poly_barrett_reduce_avx2(&mut avx_b) };
        for c in sca_b.iter_mut() {
            *c = barrett_reduce(*c);
        }
        assert_eq!(avx_b, sca_b, "Barrett mismatch at chunk {chunk}");

        let (mut avx_m, mut sca_m) = (src, src);
        unsafe { poly_tomont_avx2(&mut avx_m) };
        for c in sca_m.iter_mut() {
            *c = fqmul(*c, MONT_SQ);
        }
        assert_eq!(avx_m, sca_m, "to_mont mismatch at chunk {chunk}");
    }

    // Exhaustive csubq over [-Q, 2Q - 1] plus add/sub parity.
    let mut a = [0i16; N];
    let mut b = [0i16; N];
    for base in (-Q..2 * Q).step_by(N) {
        for j in 0..N {
            a[j] = (base + j as i16).clamp(-Q, 2 * Q - 1);
            b[j] = ((j * 73) % (Q as usize)) as i16 - 1664;
        }
        let (mut avx_c, mut sca_c) = (a, a);
        unsafe { poly_csubq_avx2(&mut avx_c) };
        for c in sca_c.iter_mut() {
            *c = csubq(*c);
        }
        assert_eq!(avx_c, sca_c);

        let (mut avx_add, mut sca_add) = (a, a);
        let (mut avx_sub, mut sca_sub) = (a, a);
        unsafe {
            poly_add_avx2(&mut avx_add, &b);
            poly_sub_avx2(&mut avx_sub, &b);
        }
        for j in 0..N {
            sca_add[j] += b[j];
            sca_sub[j] -= b[j];
        }
        assert_eq!(avx_add, sca_add);
        assert_eq!(avx_sub, sca_sub);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn test_avx2_ntt_inv_ntt_and_basemul_bit_exact_parity() {
    if !crate::lowlevel::arch::cpu_features().avx2 {
        return;
    }

    let mut va = PolyVec::zero();
    let mut vb = PolyVec::zero();
    for k in 0..K {
        for j in 0..N {
            va.0[k].0[j] = (((k + 1) * 197 + j * 37) % (Q as usize)) as i16;
            vb.0[k].0[j] = (((k + 3) * 131 + j * 53) % (Q as usize)) as i16 - 1664;
        }
        let (mut a_avx, mut a_sca) = (va.0[k].0, va.0[k].0);
        unsafe { ntt_avx2(&mut a_avx) };
        ntt_scalar(&mut a_sca);
        assert_eq!(a_avx, a_sca, "ntt_avx2 mismatch on poly {k}");

        let (mut i_avx, mut i_sca) = (a_avx, a_sca);
        unsafe { inv_ntt_avx2(&mut i_avx) };
        inv_ntt_scaled_scalar(&mut i_sca, INV_NTT_SCALE);
        assert_eq!(i_avx, i_sca, "inv_ntt_avx2 mismatch on poly {k}");

        let (mut m_avx, mut m_sca) = (a_avx, a_sca);
        unsafe { inv_ntt_tomont_avx2(&mut m_avx) };
        inv_ntt_scaled_scalar(&mut m_sca, INV_NTT_TOMONT_SCALE);
        assert_eq!(m_avx, m_sca, "inv_ntt_tomont_avx2 mismatch on poly {k}");

        va.0[k].0 = a_avx;
        ntt_scalar(&mut vb.0[k].0);

        let (mut bm_avx, mut bm_sca) = ([0i16; N], [0i16; N]);
        unsafe { poly_basemul_avx2(&mut bm_avx, &va.0[k].0, &vb.0[k].0) };
        poly_basemul_scalar(&mut bm_sca, &va.0[k].0, &vb.0[k].0);
        assert_eq!(bm_avx, bm_sca, "poly_basemul_avx2 mismatch on poly {k}");
    }

    let acc_avx = unsafe { polyvec_pointwise_acc_avx2(&va, &vb) };
    let acc_sca = PolyVec::pointwise_acc_scalar(&va, &vb);
    assert_eq!(acc_avx, acc_sca, "polyvec_pointwise_acc_avx2 mismatch");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn test_avx2_ntt_impulse_and_edge_cases() {
    if !crate::lowlevel::arch::cpu_features().avx2 {
        return;
    }
    for &idx in &[0usize, 1, 7, 8, 15, 16, 63, 128, 255] {
        let mut a = [0i16; N];
        a[idx] = 1;
        let mut b = a;
        unsafe { ntt_avx2(&mut a) };
        ntt_scalar(&mut b);
        assert_eq!(a, b, "impulse forward NTT mismatch at {idx}");
        unsafe { inv_ntt_avx2(&mut a) };
        inv_ntt_scaled_scalar(&mut b, INV_NTT_SCALE);
        assert_eq!(a, b, "impulse inverse NTT mismatch at {idx}");
    }
}
