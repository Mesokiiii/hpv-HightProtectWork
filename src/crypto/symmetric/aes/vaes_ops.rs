//! 256-bit YMM VAES + VPCLMULQDQ counter, Karatsuba fold, prologue, and 128B+J0 tail helpers.

use core::arch::x86_64::{
    __m128i, __m256i, _mm256_add_epi32, _mm256_aesenc_epi128, _mm256_aesenclast_epi128,
    _mm256_broadcastsi128_si256, _mm256_castsi256_si128, _mm256_clmulepi64_epi128,
    _mm256_extracti128_si256, _mm256_loadu_si256, _mm256_set_epi32, _mm256_set_m128i,
    _mm256_setr_epi8, _mm256_shuffle_epi8, _mm256_slli_si256, _mm256_srli_si256,
    _mm256_storeu_si256, _mm256_xor_si256, _mm256_zextsi128_si256, _mm_add_epi32, _mm_loadu_si128,
    _mm_set_epi32, _mm_xor_si128,
};

use super::ghash_clmul_ops::reduce_gf128;
use super::stitched_ops::ctr_le_xmm;

#[inline]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn bswap_mask_256() -> __m256i {
    _mm256_setr_epi8(
        15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
        15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
    )
}

#[inline]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn ctr_bswap_mask_256() -> __m256i {
    _mm256_setr_epi8(
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12,
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12,
    )
}

#[inline]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn bcast_rk(rk: &[u8; 16]) -> __m256i {
    _mm256_broadcastsi128_si256(_mm_loadu_si128(rk.as_ptr() as *const __m128i))
}

#[inline]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn ctr_init_256(iv12: &[u8; 12], ctr: u32) -> (__m256i, __m256i) {
    let c0 = ctr_le_xmm(iv12, ctr);
    let c1 = _mm_add_epi32(c0, _mm_set_epi32(1, 0, 0, 0));
    (_mm256_set_m128i(c1, c0), _mm256_set_epi32(2, 0, 0, 0, 2, 0, 0, 0))
}

/// Loads 128B from `ptr`, byte-swaps to reflected form, and reduces via 4-YMM VPCLMULQDQ.
#[inline]
#[target_feature(enable = "avx2,vpclmulqdq,pclmulqdq,sse2")]
pub(super) unsafe fn ghash_8ptr_256(
    y: __m128i, ptr: *const u8, bswap256: __m256i,
    h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8], poly: __m128i,
) -> __m128i {
    let mut p = [
        _mm256_shuffle_epi8(_mm256_loadu_si256(ptr as *const __m256i), bswap256),
        _mm256_shuffle_epi8(_mm256_loadu_si256(ptr.add(32) as *const __m256i), bswap256),
        _mm256_shuffle_epi8(_mm256_loadu_si256(ptr.add(64) as *const __m256i), bswap256),
        _mm256_shuffle_epi8(_mm256_loadu_si256(ptr.add(96) as *const __m256i), bswap256),
    ];
    p[0] = _mm256_xor_si256(p[0], _mm256_zextsi128_si256(y));
    let hp0 = _mm256_loadu_si256(h_pow[0].as_ptr() as *const __m256i);
    let hm0 = _mm256_loadu_si256(h_mid[0].as_ptr() as *const __m256i);
    let mut lo = _mm256_clmulepi64_epi128::<0x00>(p[0], hp0);
    let mut hi = _mm256_clmulepi64_epi128::<0x11>(p[0], hp0);
    let f0 = _mm256_xor_si256(p[0], _mm256_srli_si256::<8>(p[0]));
    let mut mid = _mm256_clmulepi64_epi128::<0x00>(f0, hm0);
    for i in 1..4 {
        let hp = _mm256_loadu_si256(h_pow[i * 2].as_ptr() as *const __m256i);
        let hm = _mm256_loadu_si256(h_mid[i * 2].as_ptr() as *const __m256i);
        let fi = _mm256_xor_si256(p[i], _mm256_srli_si256::<8>(p[i]));
        lo = _mm256_xor_si256(lo, _mm256_clmulepi64_epi128::<0x00>(p[i], hp));
        hi = _mm256_xor_si256(hi, _mm256_clmulepi64_epi128::<0x11>(p[i], hp));
        mid = _mm256_xor_si256(mid, _mm256_clmulepi64_epi128::<0x00>(fi, hm));
    }
    let m = _mm256_xor_si256(mid, _mm256_xor_si256(lo, hi));
    let d0_v = _mm256_xor_si256(lo, _mm256_slli_si256::<8>(m));
    let d1_v = _mm256_xor_si256(hi, _mm256_srli_si256::<8>(m));
    let d0 = _mm_xor_si128(_mm256_castsi256_si128(d0_v), _mm256_extracti128_si256::<1>(d0_v));
    let d1 = _mm_xor_si128(_mm256_castsi256_si128(d1_v), _mm256_extracti128_si256::<1>(d1_v));
    reduce_gf128(d1, d0, poly)
}

/// Encrypts 256B (8 YMM) in-place at full 2-pipe VAES throughput (seal prologue).
#[inline]
#[target_feature(enable = "avx2,vaes")]
pub(super) unsafe fn vaes_ctr8(
    rk: &[[u8; 16]; 15], ctr256: &mut __m256i, inc2: __m256i, cbs256: __m256i, ptr: *mut u8,
) {
    let rk0 = bcast_rk(&rk[0]);
    let (mut c, mut b) = (*ctr256, [rk0; 8]);
    for slot in &mut b {
        *slot = _mm256_xor_si256(_mm256_shuffle_epi8(c, cbs256), rk0);
        c = _mm256_add_epi32(c, inc2);
    }
    *ctr256 = c;
    for r in 1..14 {
        let k = bcast_rk(&rk[r]);
        for slot in &mut b { *slot = _mm256_aesenc_epi128(*slot, k); }
    }
    let rk14 = bcast_rk(&rk[14]);
    for (i, blk) in b.into_iter().enumerate() {
        let q = ptr.add(i * 32);
        let cur = _mm256_loadu_si256(q as *const __m256i);
        _mm256_storeu_si256(q as *mut __m256i, _mm256_xor_si256(cur, _mm256_aesenclast_epi128(blk, rk14)));
    }
}

/// Encrypts 128B (4 YMM) + `J0` (5th YMM) in the same 14 rounds (`E(K, J0)` at zero latency cost).
#[inline]
#[target_feature(enable = "avx2,vaes")]
pub(super) unsafe fn vaes_ctr4_with_j0(
    rk: &[[u8; 16]; 15], ctr256: &mut __m256i, inc2: __m256i, cbs256: __m256i,
    j0: __m128i, ptr: *mut u8,
) -> __m128i {
    let rk0 = bcast_rk(&rk[0]);
    let (mut c, mut b) = (*ctr256, [rk0; 5]);
    for slot in &mut b[..4] {
        *slot = _mm256_xor_si256(_mm256_shuffle_epi8(c, cbs256), rk0);
        c = _mm256_add_epi32(c, inc2);
    }
    *ctr256 = c;
    b[4] = _mm256_xor_si256(_mm256_zextsi128_si256(j0), rk0);
    for r in 1..14 {
        let k = bcast_rk(&rk[r]);
        for slot in &mut b { *slot = _mm256_aesenc_epi128(*slot, k); }
    }
    let rk14 = bcast_rk(&rk[14]);
    for i in 0..4 {
        let q = ptr.add(i * 32);
        let cur = _mm256_loadu_si256(q as *const __m256i);
        _mm256_storeu_si256(q as *mut __m256i, _mm256_xor_si256(cur, _mm256_aesenclast_epi128(b[i], rk14)));
    }
    _mm256_castsi256_si128(_mm256_aesenclast_epi128(b[4], rk14))
}
