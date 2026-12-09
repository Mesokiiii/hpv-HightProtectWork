//! Shared XMM AES-NI counter, 8-block round, and `<128B` tail + tag finalization helpers.

use core::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_loadu_si128,
    _mm_set_epi32, _mm_set_epi64x, _mm_setr_epi8, _mm_shuffle_epi8, _mm_storeu_si128,
    _mm_xor_si128,
};

use super::ghash_clmul_8x::ghash_nblocks_ptr;
use super::ghash_clmul_ops::mul_shifted;
use crate::lowlevel::memory::zeroize::Zeroize;

#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn ctr_bswap_mask() -> __m128i {
    _mm_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12)
}

#[inline]
#[target_feature(enable = "sse2")]
pub(super) unsafe fn ctr_le_xmm(iv12: &[u8; 12], ctr: u32) -> __m128i {
    let w0 = u32::from_le_bytes([iv12[0], iv12[1], iv12[2], iv12[3]]) as i32;
    let w1 = u32::from_le_bytes([iv12[4], iv12[5], iv12[6], iv12[7]]) as i32;
    let w2 = u32::from_le_bytes([iv12[8], iv12[9], iv12[10], iv12[11]]) as i32;
    _mm_set_epi32(ctr as i32, w2, w1, w0)
}

#[inline]
#[target_feature(enable = "sse2,ssse3")]
pub(super) unsafe fn next_ctr8(
    ctr_le: &mut __m128i, inc1: __m128i, cbs: __m128i, rk0: __m128i,
) -> [__m128i; 8] {
    let (mut c, mut b) = (*ctr_le, [rk0; 8]);
    for slot in &mut b {
        *slot = _mm_xor_si128(_mm_shuffle_epi8(c, cbs), rk0);
        c = _mm_add_epi32(c, inc1);
    }
    *ctr_le = c;
    b
}

#[inline]
#[target_feature(enable = "aes,sse2")]
pub(super) unsafe fn encrypt_one_xmm(rk: &[[u8; 16]; 15], mut s: __m128i) -> __m128i {
    s = _mm_xor_si128(s, _mm_loadu_si128(rk[0].as_ptr() as *const __m128i));
    for r in 1..14 { s = _mm_aesenc_si128(s, _mm_loadu_si128(rk[r].as_ptr() as *const __m128i)); }
    _mm_aesenclast_si128(s, _mm_loadu_si128(rk[14].as_ptr() as *const __m128i))
}

#[inline]
#[target_feature(enable = "aes,sse2,ssse3")]
pub(super) unsafe fn encrypt_first_8_xmm(
    rk: &[[u8; 16]; 15], ctr_le: &mut __m128i, inc1: __m128i, cbs: __m128i, ptr: *mut u8,
) {
    let mut b = next_ctr8(ctr_le, inc1, cbs, _mm_loadu_si128(rk[0].as_ptr() as *const __m128i));
    for r in 1..14 {
        let k = _mm_loadu_si128(rk[r].as_ptr() as *const __m128i);
        for x in &mut b { *x = _mm_aesenc_si128(*x, k); }
    }
    let rk14 = _mm_loadu_si128(rk[14].as_ptr() as *const __m128i);
    for (i, blk) in b.into_iter().enumerate() {
        let p = ptr.add(i * 16);
        let cur = _mm_loadu_si128(p as *const __m128i);
        _mm_storeu_si128(p as *mut __m128i, _mm_xor_si128(cur, _mm_aesenclast_si128(blk, rk14)));
    }
}

/// Processes `<128B` remainder (4-block, 1-block, partial) and finishes GCM tag using precomputed `e_j0`.
#[inline]
#[target_feature(enable = "aes,pclmulqdq,sse2,ssse3")]
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn tail_with_ej0_xmm<const IS_SEAL: bool>(
    rk: &[[u8; 16]; 15], h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8],
    mut y: __m128i, mut ctr_le: __m128i, inc1: __m128i, cbs: __m128i, e_j0: __m128i,
    bswap: __m128i, poly: __m128i, aad_len: usize, buf: &mut [u8], mut off: usize,
) -> [u8; 16] {
    let (ptr, len) = (buf.as_mut_ptr(), buf.len());
    if off + 64 <= len {
        let rk0 = _mm_loadu_si128(rk[0].as_ptr() as *const __m128i);
        let mut b = [rk0; 4];
        for slot in &mut b {
            *slot = _mm_xor_si128(_mm_shuffle_epi8(ctr_le, cbs), rk0);
            ctr_le = _mm_add_epi32(ctr_le, inc1);
        }
        for r in 1..14 {
            let k = _mm_loadu_si128(rk[r].as_ptr() as *const __m128i);
            for x in &mut b { *x = _mm_aesenc_si128(*x, k); }
        }
        let rk14 = _mm_loadu_si128(rk[14].as_ptr() as *const __m128i);
        let p = ptr.add(off);
        if !IS_SEAL { y = ghash_nblocks_ptr::<4, 4>(y, p, h_pow, h_mid, bswap, poly); }
        for (i, blk) in b.into_iter().enumerate() {
            let q = p.add(i * 16);
            let cur = _mm_loadu_si128(q as *const __m128i);
            _mm_storeu_si128(q as *mut __m128i, _mm_xor_si128(cur, _mm_aesenclast_si128(blk, rk14)));
        }
        if IS_SEAL { y = ghash_nblocks_ptr::<4, 4>(y, p, h_pow, h_mid, bswap, poly); }
        off += 64;
    }
    let h1 = _mm_loadu_si128(h_pow[7].as_ptr() as *const __m128i);
    let hm1 = _mm_loadu_si128(h_mid[7].as_ptr() as *const __m128i);
    while off + 16 <= len {
        let ks = encrypt_one_xmm(rk, _mm_shuffle_epi8(ctr_le, cbs));
        ctr_le = _mm_add_epi32(ctr_le, inc1);
        let p = ptr.add(off);
        let cur = _mm_loadu_si128(p as *const __m128i);
        let out = _mm_xor_si128(cur, ks);
        _mm_storeu_si128(p as *mut __m128i, out);
        let ct = if IS_SEAL { out } else { cur };
        y = mul_shifted(_mm_xor_si128(y, _mm_shuffle_epi8(ct, bswap)), h1, hm1, poly);
        off += 16;
    }
    if off < len {
        let mut ks = [0u8; 16];
        _mm_storeu_si128(ks.as_mut_ptr() as *mut __m128i, encrypt_one_xmm(rk, _mm_shuffle_epi8(ctr_le, cbs)));
        let mut tail = [0u8; 16];
        for i in 0..(len - off) {
            if IS_SEAL { buf[off + i] ^= ks[i]; tail[i] = buf[off + i]; }
            else { tail[i] = buf[off + i]; buf[off + i] ^= ks[i]; }
        }
        ks.zeroize();
        let x = _mm_shuffle_epi8(_mm_loadu_si128(tail.as_ptr() as *const __m128i), bswap);
        y = mul_shifted(_mm_xor_si128(y, x), h1, hm1, poly);
    }
    let lens = _mm_set_epi64x((aad_len as u64).wrapping_mul(8) as i64, (len as u64).wrapping_mul(8) as i64);
    y = mul_shifted(_mm_xor_si128(y, lens), h1, hm1, poly);
    let mut tag = [0u8; 16];
    _mm_storeu_si128(tag.as_mut_ptr() as *mut __m128i, _mm_xor_si128(_mm_shuffle_epi8(y, bswap), e_j0));
    tag
}

/// Processes `<128B` remainder and finishes GCM tag, computing `E(K, j0)` inline.
#[inline]
#[target_feature(enable = "aes,pclmulqdq,sse2,ssse3")]
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn tail_and_tag_xmm<const IS_SEAL: bool>(
    rk: &[[u8; 16]; 15], h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8],
    y: __m128i, ctr_le: __m128i, inc1: __m128i, cbs: __m128i, j0: __m128i,
    bswap: __m128i, poly: __m128i, aad_len: usize, buf: &mut [u8], off: usize,
) -> [u8; 16] {
    let e_j0 = encrypt_one_xmm(rk, j0);
    tail_with_ej0_xmm::<IS_SEAL>(rk, h_pow, h_mid, y, ctr_le, inc1, cbs, e_j0, bswap, poly, aad_len, buf, off)
}
