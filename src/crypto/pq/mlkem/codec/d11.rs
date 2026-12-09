//! FIPS 203 `d = 11` compression/decompression (`352` bytes per polynomial, ciphertext `c1`)
//! with runtime AVX2 16-lane dispatch and bit-exact portable scalar fallback.

use super::super::params::{
    barrett_reduce, compress_d, csubq, decompress_d, DU, POLY_COMP_D11_BYTES,
};
use super::super::poly::Poly;

/// Portable scalar `ByteEncode_11(Compress_11(p))`.
pub(crate) fn poly_compress_d11_scalar(p: &Poly, out: &mut [u8; POLY_COMP_D11_BYTES]) {
    for i in 0..32 {
        let mut t = [0u16; 8];
        for j in 0..8 {
            let x = csubq(barrett_reduce(p.0[8 * i + j])) as u16;
            t[j] = compress_d(x, DU);
        }
        let o = 11 * i;
        out[o] = t[0] as u8;
        out[o + 1] = ((t[0] >> 8) | (t[1] << 3)) as u8;
        out[o + 2] = ((t[1] >> 5) | (t[2] << 6)) as u8;
        out[o + 3] = (t[2] >> 2) as u8;
        out[o + 4] = ((t[2] >> 10) | (t[3] << 1)) as u8;
        out[o + 5] = ((t[3] >> 7) | (t[4] << 4)) as u8;
        out[o + 6] = ((t[4] >> 4) | (t[5] << 7)) as u8;
        out[o + 7] = (t[5] >> 1) as u8;
        out[o + 8] = ((t[5] >> 9) | (t[6] << 2)) as u8;
        out[o + 9] = ((t[6] >> 6) | (t[7] << 5)) as u8;
        out[o + 10] = (t[7] >> 3) as u8;
    }
}

/// Constant-time `ByteEncode_11(Compress_11(p))` packing 8 x 11-bit values into 11 bytes.
#[inline]
pub fn poly_compress_d11(p: &Poly, out: &mut [u8; POLY_COMP_D11_BYTES]) {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        unsafe { super::super::avx2::poly_compress_d11_avx2(&p.0, out) };
        return;
    }
    poly_compress_d11_scalar(p, out);
}

/// Portable scalar `Decompress_11(ByteDecode_11(src))`.
pub(crate) fn poly_decompress_d11_scalar(src: &[u8; POLY_COMP_D11_BYTES]) -> Poly {
    let mut p = Poly::zero();
    for i in 0..32 {
        let o = 11 * i;
        let b: [u16; 11] = [
            src[o] as u16,
            src[o + 1] as u16,
            src[o + 2] as u16,
            src[o + 3] as u16,
            src[o + 4] as u16,
            src[o + 5] as u16,
            src[o + 6] as u16,
            src[o + 7] as u16,
            src[o + 8] as u16,
            src[o + 9] as u16,
            src[o + 10] as u16,
        ];
        let t: [u16; 8] = [
            (b[0] | (b[1] << 8)) & 0x7FF,
            ((b[1] >> 3) | (b[2] << 5)) & 0x7FF,
            ((b[2] >> 6) | (b[3] << 2) | (b[4] << 10)) & 0x7FF,
            ((b[4] >> 1) | (b[5] << 7)) & 0x7FF,
            ((b[5] >> 4) | (b[6] << 4)) & 0x7FF,
            ((b[6] >> 7) | (b[7] << 1) | (b[8] << 9)) & 0x7FF,
            ((b[8] >> 2) | (b[9] << 6)) & 0x7FF,
            ((b[9] >> 5) | (b[10] << 3)) & 0x7FF,
        ];
        for j in 0..8 {
            p.0[8 * i + j] = decompress_d(t[j], DU);
        }
    }
    p
}

/// Exact `Decompress_11(ByteDecode_11(src))` unpacking 11 bytes into 8 coefficients.
#[inline]
pub fn poly_decompress_d11(src: &[u8; POLY_COMP_D11_BYTES]) -> Poly {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        let mut p = core::mem::MaybeUninit::<Poly>::uninit();
        unsafe {
            let dp = core::ptr::addr_of_mut!((*p.as_mut_ptr()).0).cast::<i16>();
            super::super::avx2::poly_decompress_d11_avx2_ptr(src, dp);
            return p.assume_init();
        }
    }
    poly_decompress_d11_scalar(src)
}
