//! Zero-spill AVX2 8-block parallel ChaCha20 20-round core kernel (x86_64).
//!
//! Rotation shuffle masks live in 32-byte aligned static memory so LLVM folds them directly
//! into `vpshufb ymm, ymm, ymmword ptr [rip + disp]` memory operands (zero YMM registers).

use core::arch::x86_64::*;

#[repr(C, align(32))]
struct Align32U8([u8; 32]);

#[repr(C, align(32))]
struct Align32I32([i32; 8]);

static ROTL16_MASK: Align32U8 = Align32U8([
    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
]);

static ROTL8_MASK: Align32U8 = Align32U8([
    3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
    3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
]);

static CTR_INC: Align32I32 = Align32I32([0, 1, 2, 3, 4, 5, 6, 7]);

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn rotl16(v: __m256i) -> __m256i {
    _mm256_shuffle_epi8(v, _mm256_load_si256(ROTL16_MASK.0.as_ptr() as *const __m256i))
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn rotl8(v: __m256i) -> __m256i {
    _mm256_shuffle_epi8(v, _mm256_load_si256(ROTL8_MASK.0.as_ptr() as *const __m256i))
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn make_ctr_vec(ctr: u32) -> __m256i {
    _mm256_add_epi32(
        _mm256_set1_epi32(ctr as i32),
        _mm256_load_si256(CTR_INC.0.as_ptr() as *const __m256i),
    )
}

/// Executes 20 ChaCha20 rounds across 8 parallel blocks and adds the initial state.
#[inline]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn chacha20_8x_core(base: &[u32; 16], ctr: u32) -> [__m256i; 16] {
    let mut x0 = _mm256_set1_epi32(base[0] as i32);
    let mut x1 = _mm256_set1_epi32(base[1] as i32);
    let mut x2 = _mm256_set1_epi32(base[2] as i32);
    let mut x3 = _mm256_set1_epi32(base[3] as i32);
    let mut x4 = _mm256_set1_epi32(base[4] as i32);
    let mut x5 = _mm256_set1_epi32(base[5] as i32);
    let mut x6 = _mm256_set1_epi32(base[6] as i32);
    let mut x7 = _mm256_set1_epi32(base[7] as i32);
    let mut x8 = _mm256_set1_epi32(base[8] as i32);
    let mut x9 = _mm256_set1_epi32(base[9] as i32);
    let mut x10 = _mm256_set1_epi32(base[10] as i32);
    let mut x11 = _mm256_set1_epi32(base[11] as i32);
    let mut x12 = make_ctr_vec(ctr);
    let mut x13 = _mm256_set1_epi32(base[13] as i32);
    let mut x14 = _mm256_set1_epi32(base[14] as i32);
    let mut x15 = _mm256_set1_epi32(base[15] as i32);

    macro_rules! qr {
        ($a:ident, $b:ident, $c:ident, $d:ident) => {
            $a = _mm256_add_epi32($a, $b);
            $d = rotl16(_mm256_xor_si256($d, $a));
            $c = _mm256_add_epi32($c, $d);
            $b = _mm256_xor_si256($b, $c);
            $b = _mm256_or_si256(_mm256_slli_epi32($b, 12), _mm256_srli_epi32($b, 20));
            $a = _mm256_add_epi32($a, $b);
            $d = rotl8(_mm256_xor_si256($d, $a));
            $c = _mm256_add_epi32($c, $d);
            $b = _mm256_xor_si256($b, $c);
            $b = _mm256_or_si256(_mm256_slli_epi32($b, 7), _mm256_srli_epi32($b, 25));
        };
    }

    // Diagonal QRs ordered so x0/x3 remain untouched across 4 consecutive QRs.
    let mut round = 0usize;
    while round < 10 {
        qr!(x0, x4, x8, x12);
        qr!(x1, x5, x9, x13);
        qr!(x2, x6, x10, x14);
        qr!(x3, x7, x11, x15);

        qr!(x1, x6, x11, x12);
        qr!(x2, x7, x8, x13);
        qr!(x3, x4, x9, x14);
        qr!(x0, x5, x10, x15);
        round += 1;
    }

    x0 = _mm256_add_epi32(x0, _mm256_set1_epi32(base[0] as i32));
    x1 = _mm256_add_epi32(x1, _mm256_set1_epi32(base[1] as i32));
    x2 = _mm256_add_epi32(x2, _mm256_set1_epi32(base[2] as i32));
    x3 = _mm256_add_epi32(x3, _mm256_set1_epi32(base[3] as i32));
    x4 = _mm256_add_epi32(x4, _mm256_set1_epi32(base[4] as i32));
    x5 = _mm256_add_epi32(x5, _mm256_set1_epi32(base[5] as i32));
    x6 = _mm256_add_epi32(x6, _mm256_set1_epi32(base[6] as i32));
    x7 = _mm256_add_epi32(x7, _mm256_set1_epi32(base[7] as i32));
    x8 = _mm256_add_epi32(x8, _mm256_set1_epi32(base[8] as i32));
    x9 = _mm256_add_epi32(x9, _mm256_set1_epi32(base[9] as i32));
    x10 = _mm256_add_epi32(x10, _mm256_set1_epi32(base[10] as i32));
    x11 = _mm256_add_epi32(x11, _mm256_set1_epi32(base[11] as i32));
    x12 = _mm256_add_epi32(x12, make_ctr_vec(ctr));
    x13 = _mm256_add_epi32(x13, _mm256_set1_epi32(base[13] as i32));
    x14 = _mm256_add_epi32(x14, _mm256_set1_epi32(base[14] as i32));
    x15 = _mm256_add_epi32(x15, _mm256_set1_epi32(base[15] as i32));

    [x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15]
}
