//! Runtime-dispatched SIMD XOR (`AVX2` -> `SSE2` -> portable `u64` SWAR fallback).

use super::fallback::xor_words;

/// XORs `src` into `dst` in-place across `dst.len().min(src.len())` bytes.
/// Dispatches to AVX2 or SSE2 on x86_64 when supported, with safe SWAR fallback everywhere.
#[inline]
pub fn xor_in_place(dst: &mut [u8], src: &[u8]) {
    let len = dst.len().min(src.len());
    if len == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let feat = super::cpuid::cpu_features();
            if feat.avx2 && len >= 32 {
                unsafe { xor_avx2(&mut dst[..len], &src[..len]) };
                return;
            }
            if feat.sse2 {
                unsafe { xor_sse2(&mut dst[..len], &src[..len]) };
                return;
            }
        }
    }
    xor_words(&mut dst[..len], &src[..len]);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn xor_avx2(dst: &mut [u8], src: &[u8]) {
    use core::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_storeu_si256, _mm256_xor_si256};

    let len = dst.len();
    let dptr = dst.as_mut_ptr();
    let sptr = src.as_ptr();
    let mut i = 0usize;

    while i + 64 <= len {
        let d0 = _mm256_loadu_si256(dptr.add(i) as *const __m256i);
        let s0 = _mm256_loadu_si256(sptr.add(i) as *const __m256i);
        let d1 = _mm256_loadu_si256(dptr.add(i + 32) as *const __m256i);
        let s1 = _mm256_loadu_si256(sptr.add(i + 32) as *const __m256i);
        _mm256_storeu_si256(dptr.add(i) as *mut __m256i, _mm256_xor_si256(d0, s0));
        _mm256_storeu_si256(dptr.add(i + 32) as *mut __m256i, _mm256_xor_si256(d1, s1));
        i += 64;
    }

    while i + 32 <= len {
        let d0 = _mm256_loadu_si256(dptr.add(i) as *const __m256i);
        let s0 = _mm256_loadu_si256(sptr.add(i) as *const __m256i);
        _mm256_storeu_si256(dptr.add(i) as *mut __m256i, _mm256_xor_si256(d0, s0));
        i += 32;
    }

    if i < len {
        xor_words(&mut dst[i..len], &src[i..len]);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn xor_sse2(dst: &mut [u8], src: &[u8]) {
    use core::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_storeu_si128, _mm_xor_si128};

    let len = dst.len();
    let dptr = dst.as_mut_ptr();
    let sptr = src.as_ptr();
    let mut i = 0usize;

    while i + 32 <= len {
        let d0 = _mm_loadu_si128(dptr.add(i) as *const __m128i);
        let s0 = _mm_loadu_si128(sptr.add(i) as *const __m128i);
        let d1 = _mm_loadu_si128(dptr.add(i + 16) as *const __m128i);
        let s1 = _mm_loadu_si128(sptr.add(i + 16) as *const __m128i);
        _mm_storeu_si128(dptr.add(i) as *mut __m128i, _mm_xor_si128(d0, s0));
        _mm_storeu_si128(dptr.add(i + 16) as *mut __m128i, _mm_xor_si128(d1, s1));
        i += 32;
    }

    while i + 16 <= len {
        let d0 = _mm_loadu_si128(dptr.add(i) as *const __m128i);
        let s0 = _mm_loadu_si128(sptr.add(i) as *const __m128i);
        _mm_storeu_si128(dptr.add(i) as *mut __m128i, _mm_xor_si128(d0, s0));
        i += 16;
    }

    if i < len {
        xor_words(&mut dst[i..len], &src[i..len]);
    }
}
