//! Zero-spill inline `asm!` 8-block stitched AES-NI + H^1..H^8 PCLMULQDQ loop (`sse2,ssse3,aes,pclmulqdq`).

use core::arch::asm;
use core::arch::x86_64::__m128i;

#[repr(C, align(16))]
struct XmmConsts {
    inc1: [u32; 4],
    cbs: [u8; 16],
    bswap: [u8; 16],
    poly: [u64; 2],
}

static XMM_CONSTS: XmmConsts = XmmConsts {
    inc1: [0, 0, 0, 1],
    cbs: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12],
    bswap: [15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    poly: [0xc200_0000_0000_0000, 0],
};

macro_rules! ctr_xmm {
    ($r:literal) => {
        concat!(
            "movdqa ", $r, ", xmm11\n",
            "paddd xmm11, [{cs}]\n",
            "pshufb ", $r, ", [{cs} + 16]\n",
            "pxor ", $r, ", xmm12\n",
        )
    };
}

macro_rules! aes8_r {
    ($off:literal) => {
        concat!(
            "movdqu xmm12, [{rk} + ", $off, "]\n",
            "aesenc xmm0, xmm12\naesenc xmm1, xmm12\naesenc xmm2, xmm12\naesenc xmm3, xmm12\n",
            "aesenc xmm4, xmm12\naesenc xmm5, xmm12\naesenc xmm6, xmm12\naesenc xmm7, xmm12\n",
        )
    };
}

macro_rules! stitch_r {
    ($rk_off:literal, $h_off:literal) => {
        concat!(
            "movdqu xmm12, [{rk} + ", $rk_off, "]\n",
            "aesenc xmm0, xmm12\naesenc xmm1, xmm12\n",
            "movdqu xmm13, [{gp} + ", $h_off, "]\npshufb xmm13, [{cs} + 32]\n",
            "movdqu xmm14, [{hp} + ", $h_off, "]\n",
            "aesenc xmm2, xmm12\naesenc xmm3, xmm12\n",
            "movdqa xmm15, xmm13\npclmulqdq xmm15, xmm14, 0x00\npxor xmm8, xmm15\n",
            "aesenc xmm4, xmm12\naesenc xmm5, xmm12\n",
            "pclmulqdq xmm14, xmm13, 0x11\npxor xmm9, xmm14\n",
            "aesenc xmm6, xmm12\naesenc xmm7, xmm12\n",
            "movdqa xmm15, xmm13\npsrldq xmm15, 8\npxor xmm13, xmm15\n",
            "movdqu xmm14, [{hm} + ", $h_off, "]\npclmulqdq xmm13, xmm14, 0x00\npxor xmm10, xmm13\n",
        )
    };
}

macro_rules! last_xor {
    ($r:literal, $off:literal) => {
        concat!(
            "aesenclast ", $r, ", xmm12\n",
            "movdqu xmm13, [{op} + ", $off, "]\n",
            "pxor ", $r, ", xmm13\n",
            "movdqu [{op} + ", $off, "], ", $r, "\n",
        )
    };
}

/// Runs `n_iters` (> 0) stitched 128-byte AES-NI + H1..H8 PCLMULQDQ iterations with zero spills.
#[inline]
#[target_feature(enable = "aes,pclmulqdq,sse2,ssse3")]
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn stitched_loop_xmm(
    rk: &[[u8; 16]; 15], h_pow: &[[u8; 16]; 8], h_mid: &[[u8; 16]; 8],
    gp: *const u8, op: *mut u8, n_iters: usize,
    ctr_le: &mut __m128i, y: &mut __m128i,
) {
    let cs = &XMM_CONSTS as *const XmmConsts;
    asm!(
        "2:",
        "movdqu xmm12, [{rk}]",
        ctr_xmm!("xmm0"), ctr_xmm!("xmm1"), ctr_xmm!("xmm2"), ctr_xmm!("xmm3"),
        ctr_xmm!("xmm4"), ctr_xmm!("xmm5"), ctr_xmm!("xmm6"), ctr_xmm!("xmm7"),
        // Round 1 + GHASH block 0 (XORed with y in xmm15)
        "movdqu xmm12, [{rk} + 16]",
        "aesenc xmm0, xmm12", "aesenc xmm1, xmm12",
        "movdqu xmm13, [{gp}]", "pshufb xmm13, [{cs} + 32]", "pxor xmm13, xmm15",
        "movdqu xmm14, [{hp}]",
        "aesenc xmm2, xmm12", "aesenc xmm3, xmm12",
        "movdqa xmm8, xmm13", "pclmulqdq xmm8, xmm14, 0x00",
        "aesenc xmm4, xmm12", "aesenc xmm5, xmm12",
        "movdqa xmm9, xmm13", "pclmulqdq xmm9, xmm14, 0x11",
        "aesenc xmm6, xmm12", "aesenc xmm7, xmm12",
        "movdqa xmm10, xmm13", "psrldq xmm10, 8", "pxor xmm10, xmm13",
        "movdqu xmm14, [{hm}]", "pclmulqdq xmm10, xmm14, 0x00",
        // Rounds 2..8 + GHASH blocks 1..7
        stitch_r!("32", "16"), stitch_r!("48", "32"), stitch_r!("64", "48"),
        stitch_r!("80", "64"), stitch_r!("96", "80"), stitch_r!("112", "96"), stitch_r!("128", "112"),
        // Round 9 + Karatsuba combine
        aes8_r!("144"),
        "pxor xmm10, xmm8", "pxor xmm10, xmm9",
        "movdqa xmm13, xmm10", "pslldq xmm13, 8", "pxor xmm8, xmm13",
        "psrldq xmm10, 8", "pxor xmm9, xmm10",
        // Round 10 + Montgomery reduction step 1
        aes8_r!("160"),
        "movdqa xmm13, xmm8", "pclmulqdq xmm13, [{cs} + 48], 0x00",
        "pshufd xmm8, xmm8, 0x4e", "pxor xmm8, xmm13",
        // Round 11 + Montgomery reduction step 2 -> y_next in xmm15
        aes8_r!("176"),
        "movdqa xmm13, xmm8", "pclmulqdq xmm13, [{cs} + 48], 0x00",
        "pshufd xmm8, xmm8, 0x4e", "pxor xmm8, xmm13",
        "movdqa xmm15, xmm9", "pxor xmm15, xmm8",
        // Rounds 12..14 + XOR-store
        aes8_r!("192"), aes8_r!("208"),
        "movdqu xmm12, [{rk} + 224]",
        last_xor!("xmm0", "0"), last_xor!("xmm1", "16"), last_xor!("xmm2", "32"), last_xor!("xmm3", "48"),
        last_xor!("xmm4", "64"), last_xor!("xmm5", "80"), last_xor!("xmm6", "96"), last_xor!("xmm7", "112"),
        "add {gp}, 128", "add {op}, 128", "sub {cnt}, 1", "jnz 2b",
        rk = in(reg) rk.as_ptr(), hp = in(reg) h_pow.as_ptr(), hm = in(reg) h_mid.as_ptr(),
        cs = in(reg) cs, gp = inout(reg) gp => _, op = inout(reg) op => _, cnt = inout(reg) n_iters => _,
        inout("xmm11") *ctr_le, inout("xmm15") *y,
        out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
        out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
        out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm12") _, out("xmm13") _, out("xmm14") _,
        options(nostack),
    );
}
