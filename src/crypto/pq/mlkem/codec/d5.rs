//! FIPS 203 `d = 5` compression/decompression (`160` bytes per polynomial, ciphertext `c2`)
//! with runtime AVX2 16-lane dispatch and bit-exact portable scalar fallback.

use super::super::params::{
    barrett_reduce, compress_d, csubq, decompress_d, DV, POLY_COMP_D5_BYTES,
};
use super::super::poly::Poly;

/// Portable scalar `ByteEncode_5(Compress_5(p))`.
pub(crate) fn poly_compress_d5_scalar(p: &Poly, out: &mut [u8; POLY_COMP_D5_BYTES]) {
    for i in 0..32 {
        let mut t = [0u8; 8];
        for j in 0..8 {
            let x = csubq(barrett_reduce(p.0[8 * i + j])) as u16;
            t[j] = compress_d(x, DV) as u8;
        }
        let o = 5 * i;
        out[o] = t[0] | (t[1] << 5);
        out[o + 1] = (t[1] >> 3) | (t[2] << 2) | (t[3] << 7);
        out[o + 2] = (t[3] >> 1) | (t[4] << 4);
        out[o + 3] = (t[4] >> 4) | (t[5] << 1) | (t[6] << 6);
        out[o + 4] = (t[6] >> 2) | (t[7] << 3);
    }
}

/// Constant-time `ByteEncode_5(Compress_5(p))` packing 8 x 5-bit values into 5 bytes.
#[inline]
pub fn poly_compress_d5(p: &Poly, out: &mut [u8; POLY_COMP_D5_BYTES]) {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        unsafe { super::super::avx2::poly_compress_d5_avx2(&p.0, out) };
        return;
    }
    poly_compress_d5_scalar(p, out);
}

/// Portable scalar `Decompress_5(ByteDecode_5(src))`.
pub(crate) fn poly_decompress_d5_scalar(src: &[u8; POLY_COMP_D5_BYTES]) -> Poly {
    let mut p = Poly::zero();
    for i in 0..32 {
        let o = 5 * i;
        let (b0, b1, b2, b3, b4) = (src[o], src[o + 1], src[o + 2], src[o + 3], src[o + 4]);
        let t: [u8; 8] = [
            b0 & 0x1F,
            ((b0 >> 5) | (b1 << 3)) & 0x1F,
            (b1 >> 2) & 0x1F,
            ((b1 >> 7) | (b2 << 1)) & 0x1F,
            ((b2 >> 4) | (b3 << 4)) & 0x1F,
            (b3 >> 1) & 0x1F,
            ((b3 >> 6) | (b4 << 2)) & 0x1F,
            b4 >> 3,
        ];
        for j in 0..8 {
            p.0[8 * i + j] = decompress_d(t[j] as u16, DV);
        }
    }
    p
}

/// Exact `Decompress_5(ByteDecode_5(src))` unpacking 5 bytes into 8 coefficients.
#[inline]
pub fn poly_decompress_d5(src: &[u8; POLY_COMP_D5_BYTES]) -> Poly {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        let mut p = core::mem::MaybeUninit::<Poly>::uninit();
        unsafe {
            let dp = core::ptr::addr_of_mut!((*p.as_mut_ptr()).0).cast::<i16>();
            super::super::avx2::poly_decompress_d5_avx2_ptr(src, dp);
            return p.assume_init();
        }
    }
    poly_decompress_d5_scalar(src)
}
