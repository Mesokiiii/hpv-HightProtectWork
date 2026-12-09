//! FIPS 203 Algorithm 8 (`SamplePolyCBD_2`, `eta = 2`): constant-time centered binomial
//! noise sampling (1-way and 4-way SHAKE256 PRF) with runtime AVX2 acceleration.

use crate::crypto::hash::keccak::shake::shake256;
use crate::crypto::hash::keccak::shake_x4::shake256_x4_fixed;
use crate::lowlevel::memory::Zeroize;

use super::super::params::K;
use super::super::poly::Poly;
use super::super::polyvec::PolyVec;

/// Portable scalar FIPS 203 Algorithm 8 (`SamplePolyCBD_2`, `eta = 2`) via 64-bit SWAR.
pub(crate) fn sample_poly_cbd2_scalar(prf_bytes: &[u8; 128]) -> Poly {
    let mut poly = Poly::zero();
    for i in 0..16 {
        let t = u64::from_le_bytes(prf_bytes[8 * i..8 * i + 8].try_into().unwrap());
        let mut d = t & 0x5555_5555_5555_5555;
        d += (t >> 1) & 0x5555_5555_5555_5555;
        for j in 0..16 {
            let a = ((d >> (4 * j)) & 0x3) as i16;
            let b = ((d >> (4 * j + 2)) & 0x3) as i16;
            poly.0[16 * i + j] = a - b;
        }
    }
    poly
}

/// FIPS 203 Algorithm 8 (`SamplePolyCBD_2`, `eta = 2`) with runtime AVX2 dispatch.
#[inline]
pub fn sample_poly_cbd2(prf_bytes: &[u8; 128]) -> Poly {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        let mut p = core::mem::MaybeUninit::<Poly>::uninit();
        unsafe {
            let dp = core::ptr::addr_of_mut!((*p.as_mut_ptr()).0).cast::<i16>();
            super::super::avx2::sample_poly_cbd2_avx2_ptr(prf_bytes, dp);
            return p.assume_init();
        }
    }
    sample_poly_cbd2_scalar(prf_bytes)
}

/// Samples one secret noise polynomial via `SamplePolyCBD_2(SHAKE256(seed || nonce))`,
/// zeroizing all temporary PRF input and output buffers on the stack.
pub fn sample_cbd2_prf(seed: &[u8; 32], nonce: u8) -> Poly {
    let mut prf_in = [0u8; 33];
    prf_in[..32].copy_from_slice(seed);
    prf_in[32] = nonce;
    let mut prf_out = [0u8; 128];
    shake256(&prf_in, &mut prf_out);

    let poly = sample_poly_cbd2(&prf_out);
    prf_in.zeroize();
    prf_out.zeroize();
    poly
}

/// Samples a `PolyVec` of `K = 4` noise polynomials in ONE 4-way `SHAKE256` evaluation.
pub fn sample_cbd2_vec(seed: &[u8; 32], nonce_offset: u8) -> PolyVec {
    let mut inputs = [[0u8; 33]; K];
    for i in 0..K {
        inputs[i][..32].copy_from_slice(seed);
        inputs[i][32] = nonce_offset + (i as u8);
    }
    let mut prf_outs = shake256_x4_fixed::<33, 128>(&inputs);
    let v = decode_cbd2_vec(&prf_outs);
    for inp in inputs.iter_mut() { inp.zeroize(); }
    for out in prf_outs.iter_mut() { out.zeroize(); }
    v
}

#[inline]
fn decode_cbd2_vec(prf_outs: &[[u8; 128]; K]) -> PolyVec {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        return unsafe { super::super::avx2::sample_cbd2_vec_avx2(prf_outs) };
    }
    let mut v = PolyVec::zero();
    for i in 0..K { v.0[i] = sample_poly_cbd2_scalar(&prf_outs[i]); }
    v
}
