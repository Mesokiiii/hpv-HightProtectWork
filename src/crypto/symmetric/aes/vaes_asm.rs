//! Zero-spill inline `asm!` 8-YMM (16-block = 256B) stitched VAES + H^1..H^8 VPCLMULQDQ loop.
//!
//! Saturates both Golden Cove / Ice Lake / Zen 4-5 VAES pipes (8 independent YMM AES chains)
//! while running two back-to-back 8-block VPCLMULQDQ GHASH passes (256B) inside the 14 rounds.

use core::arch::asm;
use core::arch::x86_64::{__m128i, __m256i, _mm256_castsi256_si128, _mm256_zextsi128_si256};

#[repr(C, align(32))]
struct VaesConsts { inc2: [u32; 8], inc4: [u32; 8], cbs256: [u8; 32], poly: [u64; 2] }

static VAES_CONSTS: VaesConsts = VaesConsts {
    inc2: [0, 0, 0, 2, 0, 0, 0, 2],
    inc4: [0, 0, 0, 4, 0, 0, 0, 4],
    cbs256: [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12,
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12,
    ],
    poly: [0xc200_0000_0000_0000, 0],
};

macro_rules! vaes_lo {
    ($off:literal) => {
        concat!(
            "vbroadcasti128 ymm12, xmmword ptr [{rk} + ", $off, "]\n",
            "vaesenc ymm0, ymm0, ymm12\nvaesenc ymm1, ymm1, ymm12\n",
            "vaesenc ymm2, ymm2, ymm12\nvaesenc ymm3, ymm3, ymm12\n",
        )
    };
}

macro_rules! vaes_hi {
    () => {
        "vaesenc ymm4, ymm4, ymm12\nvaesenc ymm5, ymm5, ymm12\nvaesenc ymm6, ymm6, ymm12\nvaesenc ymm7, ymm7, ymm12\n"
    };
}

macro_rules! ghash_pair_acc {
    ($rk:literal, $g_off:literal, $h_off:literal) => {
        concat!(
            vaes_lo!($rk),
            "vmovdqu ymm13, ymmword ptr [{gp} + ", $g_off, "]\nvpshufb ymm13, ymm13, ymm14\n",
            "vpclmulqdq ymm15, ymm13, ymmword ptr [{hp} + ", $h_off, "], 0x00\nvpxor ymm8, ymm8, ymm15\n",
            vaes_hi!(),
            "vpclmulqdq ymm15, ymm13, ymmword ptr [{hp} + ", $h_off, "], 0x11\nvpxor ymm9, ymm9, ymm15\n",
            "vpsrldq ymm15, ymm13, 8\nvpxor ymm15, ymm15, ymm13\n",
            "vpclmulqdq ymm15, ymm15, ymmword ptr [{hm} + ", $h_off, "], 0x00\nvpxor ymm10, ymm10, ymm15\n",
        )
    };
}

macro_rules! ghash_8blk_6r {
    ($r0:literal, $r1:literal, $r2:literal, $r3:literal, $r4:literal, $r5:literal,
     $g0:literal, $g1:literal, $g2:literal, $g3:literal) => {
        concat!(
            vaes_lo!($r0),
            "vmovdqu ymm13, ymmword ptr [{gp} + ", $g0, "]\nvpshufb ymm13, ymm13, ymm14\nvpxor ymm13, ymm13, ymm15\n",
            "vpclmulqdq ymm8, ymm13, ymmword ptr [{hp}], 0x00\n",
            vaes_hi!(),
            "vpclmulqdq ymm9, ymm13, ymmword ptr [{hp}], 0x11\n",
            "vpsrldq ymm15, ymm13, 8\nvpxor ymm15, ymm15, ymm13\n",
            "vpclmulqdq ymm10, ymm15, ymmword ptr [{hm}], 0x00\n",
            ghash_pair_acc!($r1, $g1, "32"),
            ghash_pair_acc!($r2, $g2, "64"),
            ghash_pair_acc!($r3, $g3, "96"),
            vaes_lo!($r4),
            "vpxor ymm10, ymm10, ymm8\nvpxor ymm10, ymm10, ymm9\n",
            "vpslldq ymm13, ymm10, 8\nvpxor ymm8, ymm8, ymm13\n",
            "vpsrldq ymm15, ymm10, 8\nvpxor ymm9, ymm9, ymm15\n",
            "vextracti128 xmm13, ymm8, 1\nvpxor xmm8, xmm8, xmm13\n",
            "vextracti128 xmm15, ymm9, 1\nvpxor xmm9, xmm9, xmm15\n",
            vaes_hi!(),
            "vpclmulqdq xmm13, xmm8, xmmword ptr [{cs} + 96], 0x00\n",
            "vpshufd xmm8, xmm8, 0x4e\nvpxor xmm8, xmm8, xmm13\n",
            vaes_lo!($r5), vaes_hi!(),
            "vpclmulqdq xmm13, xmm8, xmmword ptr [{cs} + 96], 0x00\n",
            "vpshufd xmm8, xmm8, 0x4e\nvpxor xmm8, xmm8, xmm13\nvpxor xmm15, xmm9, xmm8\n",
        )
    };
}

macro_rules! vaes_last {
    ($r:literal, $off:literal) => {
        concat!(
            "vaesenclast ", $r, ", ", $r, ", ymm12\n",
            "vpxor ", $r, ", ", $r, ", ymmword ptr [{op} + ", $off, "]\n",
            "vmovdqu ymmword ptr [{op} + ", $off, "], ", $r, "\n",
        )
    };
}

/// Runs `n_iters` (> 0) 256-byte (16-block) stitched VAES + 2×8-block VPCLMULQDQ iterations.
/// Works identically for seal (`gp = ptr, op = ptr + 256`) and open (`gp = ptr, op = ptr`).
#[inline]
#[target_feature(enable = "avx2,vaes,vpclmulqdq")]
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn vaes_loop_16x(
    rk: &[[u8; 16]; 15], h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8],
    gp: *const u8, op: *mut u8, n_iters: usize,
    ctr256: &mut __m256i, bswap256: __m256i, y: &mut __m128i,
) {
    let mut y256 = _mm256_zextsi128_si256(*y);
    let cs = &VAES_CONSTS as *const VaesConsts;
    asm!(
        "2:",
        "vbroadcasti128 ymm12, xmmword ptr [{rk}]",
        "vpaddd ymm8,  ymm11, ymmword ptr [{cs}]",
        "vpaddd ymm9,  ymm11, ymmword ptr [{cs} + 32]",
        "vpaddd ymm10, ymm8,  ymmword ptr [{cs} + 32]",
        "vpshufb ymm0, ymm11, ymmword ptr [{cs} + 64]", "vpshufb ymm1, ymm8,  ymmword ptr [{cs} + 64]",
        "vpshufb ymm2, ymm9,  ymmword ptr [{cs} + 64]", "vpshufb ymm3, ymm10, ymmword ptr [{cs} + 64]",
        "vpaddd ymm11, ymm9,  ymmword ptr [{cs} + 32]", "vpaddd ymm8,  ymm10, ymmword ptr [{cs} + 32]",
        "vpaddd ymm9,  ymm11, ymmword ptr [{cs} + 32]", "vpaddd ymm10, ymm8,  ymmword ptr [{cs} + 32]",
        "vpxor ymm0, ymm0, ymm12", "vpxor ymm1, ymm1, ymm12", "vpxor ymm2, ymm2, ymm12", "vpxor ymm3, ymm3, ymm12",
        "vpshufb ymm4, ymm11, ymmword ptr [{cs} + 64]", "vpshufb ymm5, ymm8,  ymmword ptr [{cs} + 64]",
        "vpshufb ymm6, ymm9,  ymmword ptr [{cs} + 64]", "vpshufb ymm7, ymm10, ymmword ptr [{cs} + 64]",
        "vpaddd ymm11, ymm9,  ymmword ptr [{cs} + 32]",
        "vpxor ymm4, ymm4, ymm12", "vpxor ymm5, ymm5, ymm12", "vpxor ymm6, ymm6, ymm12", "vpxor ymm7, ymm7, ymm12",
        ghash_8blk_6r!("16", "32", "48", "64", "80", "96", "0", "32", "64", "96"),
        ghash_8blk_6r!("112", "128", "144", "160", "176", "192", "128", "160", "192", "224"),
        vaes_lo!("208"), vaes_hi!(),
        "vbroadcasti128 ymm12, xmmword ptr [{rk} + 224]",
        vaes_last!("ymm0", "0"), vaes_last!("ymm1", "32"), vaes_last!("ymm2", "64"), vaes_last!("ymm3", "96"),
        vaes_last!("ymm4", "128"), vaes_last!("ymm5", "160"), vaes_last!("ymm6", "192"), vaes_last!("ymm7", "224"),
        "add {gp}, 256", "add {op}, 256", "sub {cnt}, 1", "jnz 2b",
        rk = in(reg) rk.as_ptr(), hp = in(reg) h_pow.as_ptr(), hm = in(reg) h_mid.as_ptr(),
        cs = in(reg) cs, gp = inout(reg) gp => _, op = inout(reg) op => _, cnt = inout(reg) n_iters => _,
        inout("ymm11") *ctr256, in("ymm14") bswap256, inout("ymm15") y256,
        out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm3") _,
        out("ymm4") _, out("ymm5") _, out("ymm6") _, out("ymm7") _,
        out("ymm8") _, out("ymm9") _, out("ymm10") _, out("ymm12") _, out("ymm13") _,
        options(nostack),
    );
    *y = _mm256_castsi256_si128(y256);
}
