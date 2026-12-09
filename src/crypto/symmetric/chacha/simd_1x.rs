//! 4-register row-wise SSSE3 / VEX-128 AVX2 single-block ChaCha20 & HChaCha20 (x86_64).

use core::arch::x86_64::*;

use crate::lowlevel::bits::endian::load_u32_le;

#[repr(C, align(16))]
struct Align16U8([u8; 16]);

#[repr(C, align(16))]
struct Align16U32([u32; 4]);

static SIGMA_128: Align16U32 =
    Align16U32([0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
static ROTL16_128: Align16U8 =
    Align16U8([2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13]);
static ROTL8_128: Align16U8 =
    Align16U8([3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14]);

macro_rules! chacha_row_qr {
    ($r0:ident, $r1:ident, $r2:ident, $r3:ident, $m16:ident, $m8:ident) => {
        $r0 = _mm_add_epi32($r0, $r1);
        $r3 = _mm_shuffle_epi8(_mm_xor_si128($r3, $r0), $m16);
        $r2 = _mm_add_epi32($r2, $r3);
        let t = _mm_xor_si128($r1, $r2);
        $r1 = _mm_or_si128(_mm_slli_epi32(t, 12), _mm_srli_epi32(t, 20));
        $r0 = _mm_add_epi32($r0, $r1);
        $r3 = _mm_shuffle_epi8(_mm_xor_si128($r3, $r0), $m8);
        $r2 = _mm_add_epi32($r2, $r3);
        let t = _mm_xor_si128($r1, $r2);
        $r1 = _mm_or_si128(_mm_slli_epi32(t, 7), _mm_srli_epi32(t, 25));
    };
}

macro_rules! chacha_1x_20_rounds {
    ($r0:ident, $r1:ident, $r2:ident, $r3:ident) => {{
        let m16 = _mm_load_si128(ROTL16_128.0.as_ptr() as *const __m128i);
        let m8 = _mm_load_si128(ROTL8_128.0.as_ptr() as *const __m128i);
        let mut round = 0usize;
        while round < 10 {
            chacha_row_qr!($r0, $r1, $r2, $r3, m16, m8);
            $r1 = _mm_shuffle_epi32($r1, 0x39);
            $r2 = _mm_shuffle_epi32($r2, 0x4E);
            $r3 = _mm_shuffle_epi32($r3, 0x93);
            chacha_row_qr!($r0, $r1, $r2, $r3, m16, m8);
            $r1 = _mm_shuffle_epi32($r1, 0x93);
            $r2 = _mm_shuffle_epi32($r2, 0x4E);
            $r3 = _mm_shuffle_epi32($r3, 0x39);
            round += 1;
        }
    }};
}

macro_rules! hchacha20_body {
    ($key:ident, $nonce16:ident) => {{
        let mut r0 = _mm_load_si128(SIGMA_128.0.as_ptr() as *const __m128i);
        let mut r1 = _mm_loadu_si128($key.as_ptr() as *const __m128i);
        let mut r2 = _mm_loadu_si128($key.as_ptr().add(16) as *const __m128i);
        let mut r3 = _mm_loadu_si128($nonce16.as_ptr() as *const __m128i);
        chacha_1x_20_rounds!(r0, r1, r2, r3);
        let mut out = [0u8; 32];
        _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, r0);
        _mm_storeu_si128(out.as_mut_ptr().add(16) as *mut __m128i, r3);
        out
    }};
}

macro_rules! block_body {
    ($key:ident, $counter:ident, $nonce:ident) => {{
        let o0 = _mm_load_si128(SIGMA_128.0.as_ptr() as *const __m128i);
        let o1 = _mm_loadu_si128($key.as_ptr() as *const __m128i);
        let o2 = _mm_loadu_si128($key.as_ptr().add(16) as *const __m128i);
        let o3 = _mm_setr_epi32(
            $counter as i32,
            load_u32_le(&$nonce[0..4]) as i32,
            load_u32_le(&$nonce[4..8]) as i32,
            load_u32_le(&$nonce[8..12]) as i32,
        );
        let (mut r0, mut r1, mut r2, mut r3) = (o0, o1, o2, o3);
        chacha_1x_20_rounds!(r0, r1, r2, r3);
        let mut out = [0u8; 64];
        let p = out.as_mut_ptr() as *mut __m128i;
        _mm_storeu_si128(p, _mm_add_epi32(r0, o0));
        _mm_storeu_si128(p.add(1), _mm_add_epi32(r1, o1));
        _mm_storeu_si128(p.add(2), _mm_add_epi32(r2, o2));
        _mm_storeu_si128(p.add(3), _mm_add_epi32(r3, o3));
        out
    }};
}

macro_rules! otk_body {
    ($key:ident, $nonce:ident) => {{
        let o0 = _mm_load_si128(SIGMA_128.0.as_ptr() as *const __m128i);
        let o1 = _mm_loadu_si128($key.as_ptr() as *const __m128i);
        let (mut r0, mut r1) = (o0, o1);
        let mut r2 = _mm_loadu_si128($key.as_ptr().add(16) as *const __m128i);
        let mut r3 = _mm_setr_epi32(
            0,
            load_u32_le(&$nonce[0..4]) as i32,
            load_u32_le(&$nonce[4..8]) as i32,
            load_u32_le(&$nonce[8..12]) as i32,
        );
        chacha_1x_20_rounds!(r0, r1, r2, r3);
        let mut otk = [0u8; 32];
        let p = otk.as_mut_ptr() as *mut __m128i;
        _mm_storeu_si128(p, _mm_add_epi32(r0, o0));
        _mm_storeu_si128(p.add(1), _mm_add_epi32(r1, o1));
        otk
    }};
}

/// Computes HChaCha20 subkey using 4 XMM state rows (SSSE3).
#[target_feature(enable = "sse2,ssse3")]
pub(crate) unsafe fn hchacha20_ssse3(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    hchacha20_body!(key, nonce16)
}

/// Computes HChaCha20 subkey using 4 XMM state rows (VEX-128 AVX2).
#[target_feature(enable = "avx2,ssse3")]
pub(crate) unsafe fn hchacha20_avx2(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    hchacha20_body!(key, nonce16)
}

/// Computes one 64-byte ChaCha20 block using 4 XMM state rows (SSSE3).
#[target_feature(enable = "sse2,ssse3")]
pub(crate) unsafe fn chacha20_block_ssse3(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    block_body!(key, counter, nonce)
}

/// Computes one 64-byte ChaCha20 block using 4 XMM state rows (VEX-128 AVX2).
#[target_feature(enable = "avx2,ssse3")]
pub(crate) unsafe fn chacha20_block_avx2(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    block_body!(key, counter, nonce)
}

/// Computes the 32-byte Poly1305 OTK (block 0 first half) using 4 XMM rows (SSSE3).
#[target_feature(enable = "sse2,ssse3")]
pub(crate) unsafe fn chacha20_otk_ssse3(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    otk_body!(key, nonce)
}

/// Computes the 32-byte Poly1305 OTK (block 0 first half) using 4 XMM rows (VEX-128 AVX2).
#[target_feature(enable = "avx2,ssse3")]
pub(crate) unsafe fn chacha20_otk_avx2(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    otk_body!(key, nonce)
}
