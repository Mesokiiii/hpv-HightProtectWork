//! Zero-spill SSSE3/SSE2 4-block ChaCha20 round and 4x4 transpose kernels (x86_64).

use core::arch::x86_64::*;

#[repr(C, align(16))]
struct Align16U8([u8; 16]);

#[repr(C, align(16))]
struct Align16I32([i32; 4]);

static ROTL16_MASK: Align16U8 =
    Align16U8([2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13]);
static ROTL8_MASK: Align16U8 =
    Align16U8([3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14]);
static CTR_INC: Align16I32 = Align16I32([0, 1, 2, 3]);

#[inline]
#[target_feature(enable = "sse2,ssse3")]
unsafe fn rotl16(v: __m128i) -> __m128i {
    _mm_shuffle_epi8(v, _mm_load_si128(ROTL16_MASK.0.as_ptr() as *const __m128i))
}

#[inline]
#[target_feature(enable = "sse2,ssse3")]
unsafe fn rotl8(v: __m128i) -> __m128i {
    _mm_shuffle_epi8(v, _mm_load_si128(ROTL8_MASK.0.as_ptr() as *const __m128i))
}

#[inline]
#[target_feature(enable = "sse2")]
unsafe fn make_ctr_vec(ctr: u32) -> __m128i {
    _mm_add_epi32(_mm_set1_epi32(ctr as i32), _mm_load_si128(CTR_INC.0.as_ptr() as *const __m128i))
}

/// Executes 20 ChaCha20 rounds across 4 parallel blocks and adds the initial state.
#[inline]
#[target_feature(enable = "sse2,ssse3")]
pub(super) unsafe fn chacha20_4x_core(base: &[u32; 16], ctr: u32) -> [__m128i; 16] {
    let (mut x0, mut x1) = (_mm_set1_epi32(base[0] as i32), _mm_set1_epi32(base[1] as i32));
    let (mut x2, mut x3) = (_mm_set1_epi32(base[2] as i32), _mm_set1_epi32(base[3] as i32));
    let (mut x4, mut x5) = (_mm_set1_epi32(base[4] as i32), _mm_set1_epi32(base[5] as i32));
    let (mut x6, mut x7) = (_mm_set1_epi32(base[6] as i32), _mm_set1_epi32(base[7] as i32));
    let (mut x8, mut x9) = (_mm_set1_epi32(base[8] as i32), _mm_set1_epi32(base[9] as i32));
    let (mut x10, mut x11) = (_mm_set1_epi32(base[10] as i32), _mm_set1_epi32(base[11] as i32));
    let (mut x12, mut x13) = (make_ctr_vec(ctr), _mm_set1_epi32(base[13] as i32));
    let (mut x14, mut x15) = (_mm_set1_epi32(base[14] as i32), _mm_set1_epi32(base[15] as i32));

    macro_rules! qr {
        ($a:ident, $b:ident, $c:ident, $d:ident) => {
            $a = _mm_add_epi32($a, $b);
            $d = rotl16(_mm_xor_si128($d, $a));
            $c = _mm_add_epi32($c, $d);
            $b = _mm_xor_si128($b, $c);
            $b = _mm_or_si128(_mm_slli_epi32($b, 12), _mm_srli_epi32($b, 20));
            $a = _mm_add_epi32($a, $b);
            $d = rotl8(_mm_xor_si128($d, $a));
            $c = _mm_add_epi32($c, $d);
            $b = _mm_xor_si128($b, $c);
            $b = _mm_or_si128(_mm_slli_epi32($b, 7), _mm_srli_epi32($b, 25));
        };
    }

    let mut round = 0usize;
    while round < 10 {
        qr!(x0, x4, x8, x12); qr!(x1, x5, x9, x13); qr!(x2, x6, x10, x14); qr!(x3, x7, x11, x15);
        qr!(x1, x6, x11, x12); qr!(x2, x7, x8, x13); qr!(x3, x4, x9, x14); qr!(x0, x5, x10, x15);
        round += 1;
    }

    x0 = _mm_add_epi32(x0, _mm_set1_epi32(base[0] as i32));
    x1 = _mm_add_epi32(x1, _mm_set1_epi32(base[1] as i32));
    x2 = _mm_add_epi32(x2, _mm_set1_epi32(base[2] as i32));
    x3 = _mm_add_epi32(x3, _mm_set1_epi32(base[3] as i32));
    x4 = _mm_add_epi32(x4, _mm_set1_epi32(base[4] as i32));
    x5 = _mm_add_epi32(x5, _mm_set1_epi32(base[5] as i32));
    x6 = _mm_add_epi32(x6, _mm_set1_epi32(base[6] as i32));
    x7 = _mm_add_epi32(x7, _mm_set1_epi32(base[7] as i32));
    x8 = _mm_add_epi32(x8, _mm_set1_epi32(base[8] as i32));
    x9 = _mm_add_epi32(x9, _mm_set1_epi32(base[9] as i32));
    x10 = _mm_add_epi32(x10, _mm_set1_epi32(base[10] as i32));
    x11 = _mm_add_epi32(x11, _mm_set1_epi32(base[11] as i32));
    x12 = _mm_add_epi32(x12, make_ctr_vec(ctr));
    x13 = _mm_add_epi32(x13, _mm_set1_epi32(base[13] as i32));
    x14 = _mm_add_epi32(x14, _mm_set1_epi32(base[14] as i32));
    x15 = _mm_add_epi32(x15, _mm_set1_epi32(base[15] as i32));
    [x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15]
}

#[inline]
#[target_feature(enable = "sse2,ssse3")]
unsafe fn transpose_4x4(r0: __m128i, r1: __m128i, r2: __m128i, r3: __m128i) -> [__m128i; 4] {
    let (t0, t1) = (_mm_unpacklo_epi32(r0, r1), _mm_unpackhi_epi32(r0, r1));
    let (t2, t3) = (_mm_unpacklo_epi32(r2, r3), _mm_unpackhi_epi32(r2, r3));
    [
        _mm_unpacklo_epi64(t0, t2), _mm_unpackhi_epi64(t0, t2),
        _mm_unpacklo_epi64(t1, t3), _mm_unpackhi_epi64(t1, t3),
    ]
}

/// Transposes 4 ChaCha20 blocks and XORs all 256 bytes directly into `dst`.
#[inline]
#[target_feature(enable = "sse2,ssse3")]
pub(super) unsafe fn transpose_xor_256(x: &[__m128i; 16], dst: *mut u8) {
    for q in 0..4 {
        let u = transpose_4x4(x[4 * q], x[4 * q + 1], x[4 * q + 2], x[4 * q + 3]);
        for k in 0..4 {
            let p = dst.add(k * 64 + q * 16) as *mut __m128i;
            _mm_storeu_si128(p, _mm_xor_si128(_mm_loadu_si128(p as *const __m128i), u[k]));
        }
    }
}

/// Transposes 4 ChaCha20 blocks and stores all 256 keystream bytes into `dst`.
#[inline]
#[target_feature(enable = "sse2,ssse3")]
pub(super) unsafe fn transpose_store_256(x: &[__m128i; 16], dst: *mut u8) {
    for q in 0..4 {
        let u = transpose_4x4(x[4 * q], x[4 * q + 1], x[4 * q + 2], x[4 * q + 3]);
        for k in 0..4 {
            _mm_storeu_si128(dst.add(k * 64 + q * 16) as *mut __m128i, u[k]);
        }
    }
}
