//! 4-way parallel AVX2 Keccak-f[1600] permutation operating on 256-bit YMM lanes.
//!
//! Computes four independent Keccak-f[1600] permutations simultaneously with
//! hardware `vpandn` (zero NOT instructions in Chi) and in-register 4x4 transposes.

#![cfg(target_arch = "x86_64")]

use core::arch::x86_64::{
    __m256i, _mm256_andnot_si256, _mm256_loadu_si256, _mm256_permute2x128_si256, _mm256_set1_epi64x,
    _mm256_set_epi64x, _mm256_setzero_si256, _mm256_slli_epi64, _mm256_srli_epi64,
    _mm256_storeu_si256, _mm256_unpackhi_epi64, _mm256_unpacklo_epi64, _mm256_xor_si256,
};
use core::sync::atomic::{compiler_fence, Ordering};

use crate::lowlevel::memory::zeroize::Zeroize;

use super::state::{RC, ROUNDS};

macro_rules! rol64 {
    ($x:expr, $n:literal) => {
        _mm256_xor_si256(_mm256_slli_epi64($x, $n), _mm256_srli_epi64($x, 64 - $n))
    };
}

macro_rules! xor5 {
    ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr) => {
        _mm256_xor_si256(_mm256_xor_si256(_mm256_xor_si256($a, $b), _mm256_xor_si256($c, $d)), $e)
    };
}

macro_rules! chi_row {
    ($b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr) => {(
        _mm256_xor_si256($b0, _mm256_andnot_si256($b1, $b2)),
        _mm256_xor_si256($b1, _mm256_andnot_si256($b2, $b3)),
        _mm256_xor_si256($b2, _mm256_andnot_si256($b3, $b4)),
        _mm256_xor_si256($b3, _mm256_andnot_si256($b4, $b0)),
        _mm256_xor_si256($b4, _mm256_andnot_si256($b0, $b1)),
    )};
}

/// Self-inverse 4x4 64-bit matrix transpose across four YMM registers.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn transpose_4x4(
    r0: __m256i, r1: __m256i, r2: __m256i, r3: __m256i,
) -> (__m256i, __m256i, __m256i, __m256i) {
    let t0 = _mm256_unpacklo_epi64(r0, r1);
    let t1 = _mm256_unpackhi_epi64(r0, r1);
    let t2 = _mm256_unpacklo_epi64(r2, r3);
    let t3 = _mm256_unpackhi_epi64(r2, r3);
    (
        _mm256_permute2x128_si256(t0, t2, 0x20),
        _mm256_permute2x128_si256(t1, t3, 0x20),
        _mm256_permute2x128_si256(t0, t2, 0x31),
        _mm256_permute2x128_si256(t1, t3, 0x31),
    )
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn round_x4(a: &[__m256i; 25], rc: u64) -> [__m256i; 25] {
    let c0 = xor5!(a[0], a[5], a[10], a[15], a[20]);
    let c1 = xor5!(a[1], a[6], a[11], a[16], a[21]);
    let c2 = xor5!(a[2], a[7], a[12], a[17], a[22]);
    let c3 = xor5!(a[3], a[8], a[13], a[18], a[23]);
    let c4 = xor5!(a[4], a[9], a[14], a[19], a[24]);

    let d0 = _mm256_xor_si256(c4, rol64!(c1, 1));
    let d1 = _mm256_xor_si256(c0, rol64!(c2, 1));
    let d2 = _mm256_xor_si256(c1, rol64!(c3, 1));
    let d3 = _mm256_xor_si256(c2, rol64!(c4, 1));
    let d4 = _mm256_xor_si256(c3, rol64!(c0, 1));

    let (e0, e1, e2, e3, e4) = chi_row!(
        _mm256_xor_si256(a[0], d0),
        rol64!(_mm256_xor_si256(a[6], d1), 44),
        rol64!(_mm256_xor_si256(a[12], d2), 43),
        rol64!(_mm256_xor_si256(a[18], d3), 21),
        rol64!(_mm256_xor_si256(a[24], d4), 14)
    );
    let e0 = _mm256_xor_si256(e0, _mm256_set1_epi64x(rc as i64));
    let (e5, e6, e7, e8, e9) = chi_row!(
        rol64!(_mm256_xor_si256(a[3], d3), 28), rol64!(_mm256_xor_si256(a[9], d4), 20),
        rol64!(_mm256_xor_si256(a[10], d0), 3), rol64!(_mm256_xor_si256(a[16], d1), 45),
        rol64!(_mm256_xor_si256(a[22], d2), 61));
    let (e10, e11, e12, e13, e14) = chi_row!(
        rol64!(_mm256_xor_si256(a[1], d1), 1), rol64!(_mm256_xor_si256(a[7], d2), 6),
        rol64!(_mm256_xor_si256(a[13], d3), 25), rol64!(_mm256_xor_si256(a[19], d4), 8),
        rol64!(_mm256_xor_si256(a[20], d0), 18));
    let (e15, e16, e17, e18, e19) = chi_row!(
        rol64!(_mm256_xor_si256(a[4], d4), 27), rol64!(_mm256_xor_si256(a[5], d0), 36),
        rol64!(_mm256_xor_si256(a[11], d1), 10), rol64!(_mm256_xor_si256(a[17], d2), 15),
        rol64!(_mm256_xor_si256(a[23], d3), 56));
    let (e20, e21, e22, e23, e24) = chi_row!(
        rol64!(_mm256_xor_si256(a[2], d2), 62), rol64!(_mm256_xor_si256(a[8], d3), 55),
        rol64!(_mm256_xor_si256(a[14], d4), 39), rol64!(_mm256_xor_si256(a[15], d0), 41),
        rol64!(_mm256_xor_si256(a[21], d1), 2));
    [e0,e1,e2,e3,e4, e5,e6,e7,e8,e9, e10,e11,e12,e13,e14, e15,e16,e17,e18,e19, e20,e21,e22,e23,e24]
}

#[target_feature(enable = "avx2")]
unsafe fn wipe_m256(buf: &mut [__m256i; 25]) {
    let z = _mm256_setzero_si256();
    for slot in buf.iter_mut() { core::ptr::write_volatile(slot, z); }
    compiler_fence(Ordering::SeqCst);
}

/// Permutes four independent Keccak-f[1600] states simultaneously using AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn keccak_f1600_x4_avx2(states: &mut [[u64; 25]; 4]) {
    let mut v = [_mm256_set1_epi64x(0); 25];
    for g in 0..6 {
        let base = g * 4;
        let r0 = _mm256_loadu_si256(states[0].as_ptr().add(base) as *const __m256i);
        let r1 = _mm256_loadu_si256(states[1].as_ptr().add(base) as *const __m256i);
        let r2 = _mm256_loadu_si256(states[2].as_ptr().add(base) as *const __m256i);
        let r3 = _mm256_loadu_si256(states[3].as_ptr().add(base) as *const __m256i);
        let (o0, o1, o2, o3) = transpose_4x4(r0, r1, r2, r3);
        v[base] = o0; v[base + 1] = o1; v[base + 2] = o2; v[base + 3] = o3;
    }
    v[24] = _mm256_set_epi64x(
        states[3][24] as i64, states[2][24] as i64, states[1][24] as i64, states[0][24] as i64,
    );

    let mut r = 0usize;
    while r < ROUNDS {
        let mut e = round_x4(&v, RC[r]);
        v = round_x4(&e, RC[r + 1]);
        wipe_m256(&mut e);
        r += 2;
    }

    for g in 0..6 {
        let base = g * 4;
        let (r0, r1, r2, r3) = transpose_4x4(v[base], v[base + 1], v[base + 2], v[base + 3]);
        _mm256_storeu_si256(states[0].as_mut_ptr().add(base) as *mut __m256i, r0);
        _mm256_storeu_si256(states[1].as_mut_ptr().add(base) as *mut __m256i, r1);
        _mm256_storeu_si256(states[2].as_mut_ptr().add(base) as *mut __m256i, r2);
        _mm256_storeu_si256(states[3].as_mut_ptr().add(base) as *mut __m256i, r3);
    }
    let mut last = [0u64; 4];
    _mm256_storeu_si256(last.as_mut_ptr() as *mut __m256i, v[24]);
    for k in 0..4 { states[k][24] = last[k]; }
    last.zeroize();
    wipe_m256(&mut v);
}
