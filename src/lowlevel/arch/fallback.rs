//! Portable SWAR `u64`-word XOR fallback for all architectures and SIMD tails.

#[inline(always)]
fn xor_u64_chunk(dst: &mut [u8], src: &[u8]) {
    let d = u64::from_ne_bytes([
        dst[0], dst[1], dst[2], dst[3], dst[4], dst[5], dst[6], dst[7],
    ]);
    let s = u64::from_ne_bytes([
        src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
    ]);
    dst[..8].copy_from_slice(&(d ^ s).to_ne_bytes());
}

/// XORs `src` into `dst` in-place across `dst.len().min(src.len())` bytes using unrolled `u64` words.
#[inline]
pub fn xor_words(dst: &mut [u8], src: &[u8]) {
    let len = dst.len().min(src.len());
    let mut i = 0usize;

    while i + 32 <= len {
        xor_u64_chunk(&mut dst[i..i + 8], &src[i..i + 8]);
        xor_u64_chunk(&mut dst[i + 8..i + 16], &src[i + 8..i + 16]);
        xor_u64_chunk(&mut dst[i + 16..i + 24], &src[i + 16..i + 24]);
        xor_u64_chunk(&mut dst[i + 24..i + 32], &src[i + 24..i + 32]);
        i += 32;
    }

    while i + 8 <= len {
        xor_u64_chunk(&mut dst[i..i + 8], &src[i..i + 8]);
        i += 8;
    }

    while i < len {
        dst[i] ^= src[i];
        i += 1;
    }
}
