//! AVX2 4x4 block transpose, direct 512B/tail XOR, and fused OTK+XOR kernels (x86_64).

use core::arch::x86_64::*;

use crate::lowlevel::memory::zeroize::Zeroize;

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn transpose_4x4(r0: __m256i, r1: __m256i, r2: __m256i, r3: __m256i) -> [__m256i; 4] {
    let (t0, t1) = (_mm256_unpacklo_epi32(r0, r1), _mm256_unpackhi_epi32(r0, r1));
    let (t2, t3) = (_mm256_unpacklo_epi32(r2, r3), _mm256_unpackhi_epi32(r2, r3));
    [
        _mm256_unpacklo_epi64(t0, t2), _mm256_unpackhi_epi64(t0, t2),
        _mm256_unpacklo_epi64(t1, t3), _mm256_unpackhi_epi64(t1, t3),
    ]
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn xor_vec(ptr: *mut u8, ks: __m256i) {
    let p = ptr as *mut __m256i;
    _mm256_storeu_si256(p, _mm256_xor_si256(_mm256_loadu_si256(p as *const __m256i), ks));
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn xor_partial_32(dst: *mut u8, ks: __m256i, rem: usize) {
    let mut tmp = [0u64; 4];
    _mm256_storeu_si256(tmp.as_mut_ptr() as *mut __m256i, ks);
    let src = tmp.as_ptr() as *const u8;
    let mut i = 0usize;
    while i + 8 <= rem {
        let a = core::ptr::read_unaligned(dst.add(i) as *const u64);
        let b = core::ptr::read_unaligned(src.add(i) as *const u64);
        core::ptr::write_unaligned(dst.add(i) as *mut u64, a ^ b);
        i += 8;
    }
    while i < rem { *dst.add(i) ^= *src.add(i); i += 1; }
    tmp.zeroize();
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn xor_chunk_32(dst: *mut u8, offset: usize, len: usize, ks: __m256i) {
    if offset + 32 <= len { xor_vec(dst.add(offset), ks); }
    else if offset < len { xor_partial_32(dst.add(offset), ks, len - offset); }
}

/// Transposes 8 ChaCha20 blocks and XORs all 512 bytes directly into `dst`.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn transpose_xor_512(x: &[__m256i; 16], dst: *mut u8) {
    let u = transpose_4x4(x[0], x[1], x[2], x[3]);
    let v = transpose_4x4(x[4], x[5], x[6], x[7]);
    for k in 0..4 {
        xor_vec(dst.add(k * 64), _mm256_permute2x128_si256(u[k], v[k], 0x20));
        xor_vec(dst.add((k + 4) * 64), _mm256_permute2x128_si256(u[k], v[k], 0x31));
    }
    let w = transpose_4x4(x[8], x[9], x[10], x[11]);
    let z = transpose_4x4(x[12], x[13], x[14], x[15]);
    for k in 0..4 {
        xor_vec(dst.add(k * 64 + 32), _mm256_permute2x128_si256(w[k], z[k], 0x20));
        xor_vec(dst.add((k + 4) * 64 + 32), _mm256_permute2x128_si256(w[k], z[k], 0x31));
    }
}

/// Transposes 8 ChaCha20 blocks and directly XORs `len` (`<= 512`) bytes without a 512B buffer.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn transpose_xor_partial_512(x: &[__m256i; 16], dst: *mut u8, len: usize) {
    let u = transpose_4x4(x[0], x[1], x[2], x[3]);
    let v = transpose_4x4(x[4], x[5], x[6], x[7]);
    for k in 0..4 {
        xor_chunk_32(dst, k * 64, len, _mm256_permute2x128_si256(u[k], v[k], 0x20));
        xor_chunk_32(dst, (k + 4) * 64, len, _mm256_permute2x128_si256(u[k], v[k], 0x31));
    }
    let w = transpose_4x4(x[8], x[9], x[10], x[11]);
    let z = transpose_4x4(x[12], x[13], x[14], x[15]);
    for k in 0..4 {
        xor_chunk_32(dst, k * 64 + 32, len, _mm256_permute2x128_si256(w[k], z[k], 0x20));
        xor_chunk_32(dst, (k + 4) * 64 + 32, len, _mm256_permute2x128_si256(w[k], z[k], 0x31));
    }
}

/// Extracts block 0's first 32 bytes into `otk` and XORs blocks 1..=7 (448 bytes) into `dst`.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn transpose_otk_xor_448(x: &[__m256i; 16], otk: *mut u8, dst: *mut u8) {
    let u = transpose_4x4(x[0], x[1], x[2], x[3]);
    let v = transpose_4x4(x[4], x[5], x[6], x[7]);
    _mm256_storeu_si256(otk as *mut __m256i, _mm256_permute2x128_si256(u[0], v[0], 0x20));
    xor_vec(dst.add(3 * 64), _mm256_permute2x128_si256(u[0], v[0], 0x31));
    for k in 1..4 {
        xor_vec(dst.add((k - 1) * 64), _mm256_permute2x128_si256(u[k], v[k], 0x20));
        xor_vec(dst.add((k + 3) * 64), _mm256_permute2x128_si256(u[k], v[k], 0x31));
    }
    let w = transpose_4x4(x[8], x[9], x[10], x[11]);
    let z = transpose_4x4(x[12], x[13], x[14], x[15]);
    xor_vec(dst.add(3 * 64 + 32), _mm256_permute2x128_si256(w[0], z[0], 0x31));
    for k in 1..4 {
        xor_vec(dst.add((k - 1) * 64 + 32), _mm256_permute2x128_si256(w[k], z[k], 0x20));
        xor_vec(dst.add((k + 3) * 64 + 32), _mm256_permute2x128_si256(w[k], z[k], 0x31));
    }
}

/// Extracts block 0's first 32 bytes into `otk` and directly XORs `len` (`<= 448`) bytes into `dst`.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn transpose_otk_xor_partial(
    x: &[__m256i; 16], otk: *mut u8, dst: *mut u8, len: usize,
) {
    let u = transpose_4x4(x[0], x[1], x[2], x[3]);
    let v = transpose_4x4(x[4], x[5], x[6], x[7]);
    _mm256_storeu_si256(otk as *mut __m256i, _mm256_permute2x128_si256(u[0], v[0], 0x20));
    xor_chunk_32(dst, 3 * 64, len, _mm256_permute2x128_si256(u[0], v[0], 0x31));
    for k in 1..4 {
        xor_chunk_32(dst, (k - 1) * 64, len, _mm256_permute2x128_si256(u[k], v[k], 0x20));
        xor_chunk_32(dst, (k + 3) * 64, len, _mm256_permute2x128_si256(u[k], v[k], 0x31));
    }
    let w = transpose_4x4(x[8], x[9], x[10], x[11]);
    let z = transpose_4x4(x[12], x[13], x[14], x[15]);
    xor_chunk_32(dst, 3 * 64 + 32, len, _mm256_permute2x128_si256(w[0], z[0], 0x31));
    for k in 1..4 {
        xor_chunk_32(dst, (k - 1) * 64 + 32, len, _mm256_permute2x128_si256(w[k], z[k], 0x20));
        xor_chunk_32(dst, (k + 3) * 64 + 32, len, _mm256_permute2x128_si256(w[k], z[k], 0x31));
    }
}
