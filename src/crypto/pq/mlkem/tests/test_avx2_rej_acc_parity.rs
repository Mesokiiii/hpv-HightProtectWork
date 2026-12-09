//! Bit-exact parity tests for AVX2 rejection sampling (`rej_uniform_block_avx2`),
//! precomputed `vpmaddwd` pointwise accumulation, and lazy-Barrett `inv_ntt_tomont_lazy_avx2`.

#[cfg(target_arch = "x86_64")]
use super::super::avx2::{
    inv_ntt_tomont_avx2, inv_ntt_tomont_lazy_avx2, polyvec_pointwise_acc_avx2,
    polyvec_pointwise_acc_precomp_avx2, polyvec_precomp_b_avx2, rej_uniform_block_avx2,
};
#[cfg(target_arch = "x86_64")]
use super::super::params::{barrett_reduce, K, N, Q};
#[cfg(target_arch = "x86_64")]
use super::super::polyvec::PolyVec;
#[cfg(target_arch = "x86_64")]
use super::super::sample::{rej_uniform_block_scalar, SHAKE128_RATE};

#[cfg(target_arch = "x86_64")]
#[test]
fn test_avx2_rej_uniform_boundary_and_tail_parity() {
    if !crate::lowlevel::arch::cpu_features().avx2 { return; }

    for &start_c in &[0usize, 1, 140, 247, 248, 249, 250, 255, 256] {
        for mode in 0u8..5 {
            let mut blk = [0u8; SHAKE128_RATE];
            for i in 0..56 {
                let (d1, d2): (u16, u16) = match mode {
                    0 => (0, Q as u16 - 1),
                    1 => (Q as u16, 4095),
                    2 => (Q as u16 - 1, Q as u16),
                    3 => (Q as u16, Q as u16 - 1),
                    _ => (((i * 251 + start_c * 17) % 4096) as u16, ((i * 389 + 13) % 4096) as u16),
                };
                blk[3 * i] = (d1 & 0xFF) as u8;
                blk[3 * i + 1] = ((d1 >> 8) | ((d2 & 0x0F) << 4)) as u8;
                blk[3 * i + 2] = (d2 >> 4) as u8;
            }
            let (mut avx, mut sca) = ([0i16; N], [0i16; N]);
            let ca = unsafe { rej_uniform_block_avx2(&mut avx, start_c, &blk) };
            let cs = rej_uniform_block_scalar(&mut sca, start_c, &blk);
            assert_eq!(ca, cs, "rej count mismatch start_c={start_c} mode={mode}");
            assert_eq!(avx[..ca], sca[..cs], "rej coeffs mismatch start_c={start_c} mode={mode}");
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn test_avx2_vpmaddwd_acc_precomp_and_lazy_inv_ntt_parity() {
    if !crate::lowlevel::arch::cpu_features().avx2 { return; }

    let (mut va, mut vb) = (PolyVec::zero(), PolyVec::zero());
    for k in 0..K {
        for j in 0..N {
            va.0[k].0[j] = (((k + 1) * 293 + j * 41) % (Q as usize)) as i16;
            vb.0[k].0[j] = (((k + 2) * 179 + j * 59) % (Q as usize)) as i16 - 1664;
        }
    }

    let sca = PolyVec::pointwise_acc_scalar(&va, &vb);
    let direct = unsafe { polyvec_pointwise_acc_avx2(&va, &vb) };
    assert_eq!(direct, sca, "vpmaddwd pointwise_acc_avx2 mismatch");

    let (b_mod, b_swap) = unsafe { polyvec_precomp_b_avx2(&vb) };
    let mut pre = [0i16; N];
    unsafe { polyvec_pointwise_acc_precomp_avx2(&va, &b_mod, &b_swap, &mut pre) };
    assert_eq!(pre, sca.0, "precomp pointwise_acc mismatch");

    // Lazy inv_ntt_tomont exact congruence mod Q across extremal and realistic [-1664, 1664] inputs.
    let alt: [i16; N] = core::array::from_fn(|j| if j % 2 == 0 { 1664 } else { -1664 });
    for input in [[1664i16; N], [-1664i16; N], alt, pre] {
        let (mut lazy, mut exact) = (input, input);
        unsafe {
            inv_ntt_tomont_lazy_avx2(&mut lazy);
            inv_ntt_tomont_avx2(&mut exact);
        }
        for j in 0..N {
            assert_eq!(barrett_reduce(lazy[j]), barrett_reduce(exact[j]), "lazy inv_ntt mismatch {j}");
        }
    }
}
