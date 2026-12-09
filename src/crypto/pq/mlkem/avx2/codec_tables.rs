//! 32-byte-aligned AVX2 shuffle masks, shift multipliers, and `vpmaddwd` zeta tables
//! for ML-KEM-1024 codecs (`d = 1, 5, 11, 12`) and fused pointwise accumulation.

use core::arch::x86_64::{__m256i, _mm256_load_si256};

use super::super::params::{QINV, ZETAS};
use super::tables::Aligned16;

/// 32-byte-aligned 32-byte vector constant for aligned `vpshufb` mask loads.
#[repr(C, align(32))]
#[derive(Clone, Copy)]
pub(crate) struct Align32(pub [u8; 32]);

/// Aligned 256-bit load of a 32-byte shuffle mask constant.
#[inline]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn load_u8x32(t: &Align32) -> __m256i {
    _mm256_load_si256(t.0.as_ptr() as *const __m256i)
}

const fn dup16(lane: [u8; 16]) -> Align32 {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 16 {
        out[i] = lane[i];
        out[i + 16] = lane[i];
        i += 1;
    }
    Align32(out)
}

const fn dup8(lane: [i16; 8]) -> Aligned16 {
    let mut out = [0i16; 16];
    let mut i = 0;
    while i < 8 {
        out[i] = lane[i];
        out[i + 8] = lane[i];
        i += 1;
    }
    Aligned16(out)
}

const Z: u8 = 0x80;

/// Unpacks 12 bytes per 128-bit lane into 8 overlapping `u16` pairs for `d = 12` / `rej_uniform`.
pub(crate) static UNPACK12_SHUF: Align32 = dup16([0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11]);
/// Strips high zero byte of each 24-bit dword into 12 contiguous bytes per 128-bit lane.
pub(crate) static PACK12_SHUF: Align32 = dup16([0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, Z, Z, Z, Z]);

/// Packs two 5-byte qword tails into 10 contiguous bytes per 128-bit lane (`d = 5`).
pub(crate) static PACK5_SHUF: Align32 = dup16([0, 1, 2, 3, 4, 8, 9, 10, 11, 12, Z, Z, Z, Z, Z, Z]);
/// Expands 5 bytes per 128-bit lane into 8 `u16` windows containing 5-bit fields (`d = 5`).
pub(crate) static UNPACK5_SHUF: Align32 = dup16([0, 1, 0, 1, 1, 2, 1, 2, 2, 3, 3, 4, 3, 4, 4, Z]);
/// Per-lane left-shift multipliers aligning all 8 5-bit fields to bits `10..14` for `mulhrs`.
pub(crate) static UNPACK5_MULT: Aligned16 = dup8([1024, 32, 256, 8, 64, 512, 16, 128]);

/// Low 6 bytes (`q0[0..6]`) of packed 11-byte stream per 128-bit lane (`d = 11`).
pub(crate) static PACK11_LO_SHUF: Align32 = dup16([0, 1, 2, 3, 4, 5, Z, Z, Z, Z, Z, Z, Z, Z, Z, Z]);
/// High 6 bytes (`(q1 << 4)[0..6]`) overlapping byte 5 of 11-byte stream (`d = 11`).
pub(crate) static PACK11_HI_SHUF: Align32 = dup16([Z, Z, Z, Z, Z, 8, 9, 10, 11, 12, 13, Z, Z, Z, Z, Z]);

/// Pass-A byte pairs (left-shifted by `vpmullw`) for `d = 11` unpacking into bits `4..14`.
pub(crate) static UNPACK11_A_SHUF: Align32 = dup16([0, 1, 1, 2, 3, 4, 4, 5, 5, 6, 7, 8, 8, 9, Z, Z]);
pub(crate) static UNPACK11_A_MULT: Aligned16 = dup8([16, 2, 64, 8, 1, 32, 4, 0]);
pub(crate) static UNPACK11_A_MASK: Aligned16 = dup8([0x7FF0, 0x7FF0, 0x7FC0, 0x7FF0, 0x7FF0, 0x7FE0, 0x7FF0, 0]);

/// Pass-B byte pairs (right-shifted by `vpmulhuw`) for lanes 2, 5, 7 of `d = 11` unpacking.
pub(crate) static UNPACK11_B_SHUF: Align32 = dup16([Z, Z, Z, Z, 2, Z, Z, Z, Z, Z, 6, Z, Z, Z, 9, 10]);
pub(crate) static UNPACK11_B_MULT: Aligned16 = dup8([0, 0, 0x4000, 0, 0, 0x2000, 0, i16::MIN]);
pub(crate) static UNPACK11_B_MASK: Aligned16 = dup8([0, 0, 0x0030, 0, 0, 0x0010, 0, 0x7FF0]);

/// 16 single-bit masks `[1 << 0 .. 1 << 15]` for constant-time `poly_from_msg_avx2`.
pub(crate) static MSG_BIT_MASKS: Aligned16 = Aligned16([
    1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, i16::MIN,
]);

/// Swaps adjacent `i16` pairs `(a0, a1) -> (a1, a0)` for `vpmaddwd` degree-2 basemul.
pub(crate) static SWAP16_SHUF: Align32 = dup16([2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13]);

/// Odd-lane zeta vectors `[0, +z0, 0, -z0, ..., 0, +z3, 0, -z3]` for 16-coeff chunks `0..16`.
const fn build_acc_z() -> [Aligned16; 16] {
    let mut t = [Aligned16([0; 16]); 16];
    let mut c = 0;
    while c < 16 {
        let b = 64 + 4 * c;
        let (z0, z1, z2, z3) = (ZETAS[b], ZETAS[b + 1], ZETAS[b + 2], ZETAS[b + 3]);
        t[c] = Aligned16([0, z0, 0, -z0, 0, z1, 0, -z1, 0, z2, 0, -z2, 0, z3, 0, -z3]);
        c += 1;
    }
    t
}

const fn mul_qinv_16(src: &[Aligned16; 16]) -> [Aligned16; 16] {
    let mut out = [Aligned16([0; 16]); 16];
    let mut c = 0;
    while c < 16 {
        let mut j = 0;
        while j < 16 {
            out[c].0[j] = src[c].0[j].wrapping_mul(QINV);
            j += 1;
        }
        c += 1;
    }
    out
}

pub(crate) static ACC_Z: [Aligned16; 16] = build_acc_z();
pub(crate) static ACC_Z_QINV: [Aligned16; 16] = mul_qinv_16(&ACC_Z);
