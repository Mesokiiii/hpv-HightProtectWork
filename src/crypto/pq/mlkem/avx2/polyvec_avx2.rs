//! Whole-vector AVX2 `PolyVec` NTT and codec wrappers (`K = 4`).
//!
//! Marking the `K = 4` loop `#[target_feature(enable = "avx2")]` avoids redundant
//! `vzeroupper` transitions between polynomials and enables cross-poly register reuse.

use core::mem::MaybeUninit;

use super::super::params::{K, POLYVEC_BYTES, POLYVEC_COMP_D11_BYTES, POLY_BYTES, POLY_COMP_D11_BYTES};
use super::super::poly::Poly;
use super::super::polyvec::{chunk_mut, chunk_ref, PolyVec};
use super::codec_d11_avx2::{poly_compress_d11_avx2, poly_decompress_d11_avx2_ptr};
use super::inv_ntt_avx2::inv_ntt_avx2;
use super::ntt_avx2::ntt_avx2;
use super::pack12_avx2::{
    poly_from_bytes_12_avx2_ptr, poly_from_bytes_12_checked_avx2_ptr, poly_to_bytes_12_avx2,
};

#[target_feature(enable = "avx2")]
pub unsafe fn polyvec_ntt_avx2(v: &mut PolyVec) {
    for p in v.0.iter_mut() {
        ntt_avx2(&mut p.0);
    }
}

#[target_feature(enable = "avx2")]
pub unsafe fn polyvec_inv_ntt_avx2(v: &mut PolyVec) {
    for p in v.0.iter_mut() {
        inv_ntt_avx2(&mut p.0);
    }
}

#[target_feature(enable = "avx2")]
pub unsafe fn polyvec_compress_d11_avx2(v: &PolyVec, out: &mut [u8; POLYVEC_COMP_D11_BYTES]) {
    for i in 0..K {
        poly_compress_d11_avx2(&v.0[i].0, chunk_mut::<POLY_COMP_D11_BYTES>(out, i));
    }
}

#[target_feature(enable = "avx2")]
pub unsafe fn polyvec_decompress_d11_avx2(src: &[u8; POLYVEC_COMP_D11_BYTES]) -> PolyVec {
    let mut v = MaybeUninit::<PolyVec>::uninit();
    let base = core::ptr::addr_of_mut!((*v.as_mut_ptr()).0).cast::<Poly>();
    for i in 0..K {
        let dp = core::ptr::addr_of_mut!((*base.add(i)).0).cast::<i16>();
        poly_decompress_d11_avx2_ptr(chunk_ref::<POLY_COMP_D11_BYTES>(src, i), dp);
    }
    v.assume_init()
}

#[target_feature(enable = "avx2")]
pub unsafe fn polyvec_to_bytes_12_avx2(v: &PolyVec, out: &mut [u8; POLYVEC_BYTES]) {
    for i in 0..K {
        poly_to_bytes_12_avx2(&v.0[i].0, chunk_mut::<POLY_BYTES>(out, i));
    }
}

#[target_feature(enable = "avx2")]
pub unsafe fn polyvec_from_bytes_12_avx2(src: &[u8; POLYVEC_BYTES]) -> PolyVec {
    let mut v = MaybeUninit::<PolyVec>::uninit();
    let base = core::ptr::addr_of_mut!((*v.as_mut_ptr()).0).cast::<Poly>();
    for i in 0..K {
        let dp = core::ptr::addr_of_mut!((*base.add(i)).0).cast::<i16>();
        poly_from_bytes_12_avx2_ptr(chunk_ref::<POLY_BYTES>(src, i), dp);
    }
    v.assume_init()
}

#[target_feature(enable = "avx2")]
pub unsafe fn polyvec_from_bytes_12_checked_avx2(src: &[u8; POLYVEC_BYTES]) -> Option<PolyVec> {
    let mut v = MaybeUninit::<PolyVec>::uninit();
    let base = core::ptr::addr_of_mut!((*v.as_mut_ptr()).0).cast::<Poly>();
    for i in 0..K {
        let dp = core::ptr::addr_of_mut!((*base.add(i)).0).cast::<i16>();
        if !poly_from_bytes_12_checked_avx2_ptr(chunk_ref::<POLY_BYTES>(src, i), dp) {
            return None;
        }
    }
    Some(v.assume_init())
}
