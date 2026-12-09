//! FIPS 203 `d = 12` polynomial byte serialization (`384` bytes per polynomial)
//! with runtime AVX2 16-lane dispatch and bit-exact portable scalar fallback.

use super::super::params::{barrett_reduce, csubq, POLY_BYTES, Q};
use super::super::poly::Poly;

/// Portable scalar canonical `ByteEncode_12(p)`.
pub(crate) fn poly_to_bytes_12_scalar(p: &Poly, out: &mut [u8; POLY_BYTES]) {
    for i in 0..128 {
        let t0 = csubq(barrett_reduce(p.0[2 * i])) as u16;
        let t1 = csubq(barrett_reduce(p.0[2 * i + 1])) as u16;
        let o = 3 * i;
        out[o] = (t0 & 0xFF) as u8;
        out[o + 1] = ((t0 >> 8) | ((t1 & 0x0F) << 4)) as u8;
        out[o + 2] = (t1 >> 4) as u8;
    }
}

/// Canonical `ByteEncode_12(p)` packing 256 coefficients in `[0, q-1]` into 384 bytes.
#[inline]
pub fn poly_to_bytes_12(p: &Poly, out: &mut [u8; POLY_BYTES]) {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        unsafe { super::super::avx2::poly_to_bytes_12_avx2(&p.0, out) };
        return;
    }
    poly_to_bytes_12_scalar(p, out);
}

/// Portable scalar `ByteDecode_12(src)`.
pub(crate) fn poly_from_bytes_12_scalar(src: &[u8; POLY_BYTES]) -> Poly {
    let mut p = Poly::zero();
    for i in 0..128 {
        let o = 3 * i;
        let (b0, b1, b2) = (src[o] as u16, src[o + 1] as u16, src[o + 2] as u16);
        let t0 = b0 | ((b1 & 0x0F) << 8);
        let t1 = (b1 >> 4) | (b2 << 4);
        p.0[2 * i] = csubq(t0 as i16);
        p.0[2 * i + 1] = csubq(t1 as i16);
    }
    p
}

/// `ByteDecode_12(src)` unpacking 384 bytes into 256 coefficients reduced mod `q`.
#[inline]
pub fn poly_from_bytes_12(src: &[u8; POLY_BYTES]) -> Poly {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        let mut p = core::mem::MaybeUninit::<Poly>::uninit();
        unsafe {
            let dp = core::ptr::addr_of_mut!((*p.as_mut_ptr()).0).cast::<i16>();
            super::super::avx2::poly_from_bytes_12_avx2_ptr(src, dp);
            return p.assume_init();
        }
    }
    poly_from_bytes_12_scalar(src)
}

/// Portable scalar checked `ByteDecode_12(src)`.
pub(crate) fn poly_from_bytes_12_checked_scalar(src: &[u8; POLY_BYTES]) -> Option<Poly> {
    let mut p = Poly::zero();
    let q_u16 = Q as u16;
    for i in 0..128 {
        let o = 3 * i;
        let (b0, b1, b2) = (src[o] as u16, src[o + 1] as u16, src[o + 2] as u16);
        let t0 = b0 | ((b1 & 0x0F) << 8);
        let t1 = (b1 >> 4) | (b2 << 4);
        if t0 >= q_u16 || t1 >= q_u16 {
            return None;
        }
        p.0[2 * i] = t0 as i16;
        p.0[2 * i + 1] = t1 as i16;
    }
    Some(p)
}

/// FIPS 203 Section 7.2 checked `ByteDecode_12`: returns `None` if any 12-bit value `>= q`.
#[inline]
pub fn poly_from_bytes_12_checked(src: &[u8; POLY_BYTES]) -> Option<Poly> {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        let mut p = core::mem::MaybeUninit::<Poly>::uninit();
        unsafe {
            let dp = core::ptr::addr_of_mut!((*p.as_mut_ptr()).0).cast::<i16>();
            if super::super::avx2::poly_from_bytes_12_checked_avx2_ptr(src, dp) {
                return Some(p.assume_init());
            }
            return None;
        }
    }
    poly_from_bytes_12_checked_scalar(src)
}
