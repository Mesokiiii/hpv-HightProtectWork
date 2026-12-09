//! Low-level PCLMULQDQ GF(2^128) field primitives & 4-block aggregated Karatsuba core.

use core::arch::x86_64::{
    __m128i, _mm_and_si128, _mm_clmulepi64_si128, _mm_or_si128, _mm_set_epi64x, _mm_setr_epi8,
    _mm_shuffle_epi32, _mm_slli_epi64, _mm_slli_si128, _mm_srai_epi32, _mm_srli_epi64,
    _mm_srli_si128, _mm_xor_si128,
};

/// 16-byte reversal shuffle mask converting big-endian NIST GCM blocks to reflected LE form.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn bswap_mask() -> __m128i {
    _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0)
}

/// Reduction constant `R*(t) = t^63 + t^62 + t^57 = 0xc200_0000_0000_0000` in lane 0.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn poly_lo() -> __m128i {
    _mm_set_epi64x(0, 0xc200_0000_0000_0000u64 as i64)
}

/// Places `x_lo ^ x_hi` in the low 64-bit lane for Karatsuba middle product.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn fold_xor64(x: __m128i) -> __m128i {
    _mm_xor_si128(x, _mm_srli_si128(x, 8))
}

/// Computes `(t * h) mod (t^128 + t^127 + t^126 + t^121 + 1)` branchlessly in constant time.
#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn shift_mod_p_star(h: __m128i) -> __m128i {
    let shl1 = _mm_or_si128(_mm_slli_epi64(h, 1), _mm_slli_si128(_mm_srli_epi64(h, 63), 8));
    let mask = _mm_shuffle_epi32(_mm_srai_epi32(h, 31), 0xff);
    let p_red = _mm_set_epi64x(0xc200_0000_0000_0000u64 as i64, 1);
    _mm_xor_si128(shl1, _mm_and_si128(mask, p_red))
}

/// Gueron/Kounavis 2-CLMUL Montgomery reduction modulo `P*(t) = t^128 + R*(t)*t^64 + 1`.
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
pub(super) unsafe fn reduce_gf128(d1: __m128i, d0: __m128i, poly: __m128i) -> __m128i {
    let t1 = _mm_clmulepi64_si128(d0, poly, 0x00);
    let v = _mm_xor_si128(_mm_shuffle_epi32(d0, 0x4e), t1);
    let t2 = _mm_clmulepi64_si128(v, poly, 0x00);
    let w = _mm_xor_si128(_mm_shuffle_epi32(v, 0x4e), t2);
    _mm_xor_si128(d1, w)
}

/// Single-block Karatsuba carryless multiply by pre-shifted `b_hat` + fast reduction.
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
pub(super) unsafe fn mul_shifted(a: __m128i, b_hat: __m128i, bx: __m128i, poly: __m128i) -> __m128i {
    let lo = _mm_clmulepi64_si128(a, b_hat, 0x00);
    let hi = _mm_clmulepi64_si128(a, b_hat, 0x11);
    let m = _mm_clmulepi64_si128(fold_xor64(a), bx, 0x00);
    let mid = _mm_xor_si128(m, _mm_xor_si128(lo, hi));
    let d0 = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    let d1 = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    reduce_gf128(d1, d0, poly)
}

/// 4-block aggregated Karatsuba GHASH step: ONE polynomial reduction per 64 bytes.
/// Computes `(y ^ x0)*H^4 ^ x1*H^3 ^ x2*H^2 ^ x3*H^1` in reflected GF(2^128).
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
pub(super) unsafe fn ghash_4blocks(
    y: __m128i,
    x: [__m128i; 4],
    hp: &[__m128i; 4],
    hx: &[__m128i; 4],
    poly: __m128i,
) -> __m128i {
    let a = [_mm_xor_si128(y, x[0]), x[1], x[2], x[3]];

    let lo0 = _mm_clmulepi64_si128(a[0], hp[3], 0x00);
    let lo1 = _mm_clmulepi64_si128(a[1], hp[2], 0x00);
    let lo2 = _mm_clmulepi64_si128(a[2], hp[1], 0x00);
    let lo3 = _mm_clmulepi64_si128(a[3], hp[0], 0x00);
    let lo = _mm_xor_si128(_mm_xor_si128(lo0, lo1), _mm_xor_si128(lo2, lo3));

    let hi0 = _mm_clmulepi64_si128(a[0], hp[3], 0x11);
    let hi1 = _mm_clmulepi64_si128(a[1], hp[2], 0x11);
    let hi2 = _mm_clmulepi64_si128(a[2], hp[1], 0x11);
    let hi3 = _mm_clmulepi64_si128(a[3], hp[0], 0x11);
    let hi = _mm_xor_si128(_mm_xor_si128(hi0, hi1), _mm_xor_si128(hi2, hi3));

    let m0 = _mm_clmulepi64_si128(fold_xor64(a[0]), hx[3], 0x00);
    let m1 = _mm_clmulepi64_si128(fold_xor64(a[1]), hx[2], 0x00);
    let m2 = _mm_clmulepi64_si128(fold_xor64(a[2]), hx[1], 0x00);
    let m3 = _mm_clmulepi64_si128(fold_xor64(a[3]), hx[0], 0x00);
    let m = _mm_xor_si128(_mm_xor_si128(m0, m1), _mm_xor_si128(m2, m3));

    let mid = _mm_xor_si128(m, _mm_xor_si128(lo, hi));
    let d0 = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    let d1 = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    reduce_gf128(d1, d0, poly)
}
