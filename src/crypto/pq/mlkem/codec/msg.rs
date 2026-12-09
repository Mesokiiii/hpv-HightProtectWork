//! FIPS 203 `d = 1` message encoding/decoding (`Decompress_1` / `Compress_1`)
//! with runtime AVX2 16-lane dispatch and bit-exact portable scalar fallback.

use super::super::params::{barrett_reduce, compress_d, csubq, Q};
use super::super::poly::Poly;

/// Portable scalar `Decompress_1(ByteDecode_1(msg))`.
pub(crate) fn poly_from_msg_scalar(msg: &[u8; 32]) -> Poly {
    const HALF_Q: i16 = (Q + 1) / 2;
    let mut p = Poly::zero();
    for (i, &byte) in msg.iter().enumerate() {
        for j in 0..8 {
            let mask = -(((byte >> j) & 1) as i16);
            p.0[8 * i + j] = mask & HALF_Q;
        }
    }
    p
}

/// Constant-time `Decompress_1(ByteDecode_1(msg))`: maps each bit to `0` or `(q+1)/2 = 1665`.
#[inline]
pub fn poly_from_msg(msg: &[u8; 32]) -> Poly {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        let mut p = core::mem::MaybeUninit::<Poly>::uninit();
        unsafe {
            let dp = core::ptr::addr_of_mut!((*p.as_mut_ptr()).0).cast::<i16>();
            super::super::avx2::poly_from_msg_avx2_ptr(msg, dp);
            return p.assume_init();
        }
    }
    poly_from_msg_scalar(msg)
}

/// Portable scalar `ByteEncode_1(Compress_1(p))`.
pub(crate) fn poly_to_msg_scalar(p: &Poly) -> [u8; 32] {
    let mut msg = [0u8; 32];
    for (i, out_byte) in msg.iter_mut().enumerate() {
        let mut acc = 0u8;
        for j in 0..8 {
            let x = csubq(barrett_reduce(p.0[8 * i + j])) as u16;
            acc |= (compress_d(x, 1) as u8) << j;
        }
        *out_byte = acc;
    }
    msg
}

/// Constant-time `ByteEncode_1(Compress_1(p))` recovering a 32-byte message.
#[inline]
pub fn poly_to_msg(p: &Poly) -> [u8; 32] {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        return unsafe { super::super::avx2::poly_to_msg_avx2(&p.0) };
    }
    poly_to_msg_scalar(p)
}
