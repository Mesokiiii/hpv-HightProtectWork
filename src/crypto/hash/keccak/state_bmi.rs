//! BMI1 (`andn`) + BMI2 (`rorx`) single-lane Keccak-f[1600] & sponge fast paths.
//!
//! Replaces 5-NOT lane complementing with native 3-operand `andn` (zero NOTs,
//! zero entry/exit inversions) and non-destructive `rorx` rotations in a pure-SSA
//! 2-round ping-pong loop sized to stay resident in the CPU uop cache (DSB).

#![cfg(target_arch = "x86_64")]

use core::sync::atomic::{AtomicU8, Ordering};

use crate::lowlevel::memory::zeroize::Zeroize;

use super::state::{RC, ROUNDS};

static BMI_CACHE: AtomicU8 = AtomicU8::new(0);

/// Returns `true` if both x86_64 BMI1 (`andn`) and BMI2 (`rorx`) are supported.
#[inline]
pub(crate) fn has_bmi1_bmi2() -> bool {
    let cached = BMI_CACHE.load(Ordering::Relaxed);
    if cached != 0 { return cached == 2; }
    let ok = crate::lowlevel::arch::cpu_features().bmi2
        && std::arch::is_x86_feature_detected!("bmi1");
    BMI_CACHE.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
    ok
}

macro_rules! chi_row_bmi {
    ($b0:expr, $b1:expr, $b2:expr, $b3:expr, $b4:expr) => {{
        let (b0, b1, b2, b3, b4) = ($b0, $b1, $b2, $b3, $b4);
        (
            b0 ^ ((!b1) & b2),
            b1 ^ ((!b2) & b3),
            b2 ^ ((!b3) & b4),
            b3 ^ ((!b4) & b0),
            b4 ^ ((!b0) & b1),
        )
    }};
}

macro_rules! round_bmi_step {
    ($a:expr, $rc:expr) => {{
        let a = $a;
        let c0 = ((a[0] ^ a[5]) ^ (a[10] ^ a[15])) ^ a[20];
        let c1 = ((a[1] ^ a[6]) ^ (a[11] ^ a[16])) ^ a[21];
        let c2 = ((a[2] ^ a[7]) ^ (a[12] ^ a[17])) ^ a[22];
        let c3 = ((a[3] ^ a[8]) ^ (a[13] ^ a[18])) ^ a[23];
        let c4 = ((a[4] ^ a[9]) ^ (a[14] ^ a[19])) ^ a[24];
        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);

        let (b0, b1, b2) = (a[0] ^ d0, (a[6] ^ d1).rotate_left(44), (a[12] ^ d2).rotate_left(43));
        let (b3, b4) = ((a[18] ^ d3).rotate_left(21), (a[24] ^ d4).rotate_left(14));
        let e0 = (b0 ^ $rc) ^ ((!b1) & b2);
        let e1 = b1 ^ ((!b2) & b3);
        let e2 = b2 ^ ((!b3) & b4);
        let e3 = b3 ^ ((!b4) & b0);
        let e4 = b4 ^ ((!b0) & b1);

        let (e5, e6, e7, e8, e9) = chi_row_bmi!(
            (a[3] ^ d3).rotate_left(28), (a[9] ^ d4).rotate_left(20),
            (a[10] ^ d0).rotate_left(3), (a[16] ^ d1).rotate_left(45), (a[22] ^ d2).rotate_left(61));
        let (e10, e11, e12, e13, e14) = chi_row_bmi!(
            (a[1] ^ d1).rotate_left(1), (a[7] ^ d2).rotate_left(6),
            (a[13] ^ d3).rotate_left(25), (a[19] ^ d4).rotate_left(8), (a[20] ^ d0).rotate_left(18));
        let (e15, e16, e17, e18, e19) = chi_row_bmi!(
            (a[4] ^ d4).rotate_left(27), (a[5] ^ d0).rotate_left(36),
            (a[11] ^ d1).rotate_left(10), (a[17] ^ d2).rotate_left(15), (a[23] ^ d3).rotate_left(56));
        let (e20, e21, e22, e23, e24) = chi_row_bmi!(
            (a[2] ^ d2).rotate_left(62), (a[8] ^ d3).rotate_left(55),
            (a[14] ^ d4).rotate_left(39), (a[15] ^ d0).rotate_left(41), (a[21] ^ d1).rotate_left(2));
        [e0,e1,e2,e3,e4, e5,e6,e7,e8,e9, e10,e11,e12,e13,e14, e15,e16,e17,e18,e19, e20,e21,e22,e23,e24]
    }};
}

#[target_feature(enable = "bmi1,bmi2")]
#[inline(never)]
unsafe fn permute_bmi_inplace(state: &mut [u64; 25]) {
    let mut a = *state;
    let mut r = 0usize;
    while r < ROUNDS {
        let mut e = round_bmi_step!(a, RC[r]);
        a = round_bmi_step!(e, RC[r + 1]);
        e.zeroize();
        r += 2;
    }
    *state = a;
    a.zeroize();
}

#[inline(always)]
fn xor_rate_block<const RATE: usize>(a: &mut [u64; 25], block: &[u8]) {
    for (dst, w) in a[..(RATE >> 3)].iter_mut().zip(block.chunks_exact(8)) {
        *dst ^= u64::from_le_bytes(w.try_into().unwrap());
    }
}

/// Applies the 24-round Keccak-f[1600] permutation in-place using BMI1 + BMI2.
#[target_feature(enable = "bmi1,bmi2")]
pub(crate) unsafe fn keccak_f1600_bmi(state: &mut [u64; 25]) {
    permute_bmi_inplace(state);
}

/// Absorbs contiguous whole `RATE`-byte blocks inside a single BMI1+BMI2 frame.
#[target_feature(enable = "bmi1,bmi2")]
pub(crate) unsafe fn absorb_blocks_bmi<const RATE: usize>(state: &mut [u64; 25], blocks: &[u8]) {
    for block in blocks.chunks_exact(RATE) {
        xor_rate_block::<RATE>(state, block);
        permute_bmi_inplace(state);
    }
}

/// One-shot FIPS 202 sponge hash (`OUT <= RATE`, `OUT % 8 == 0`) in one BMI1+BMI2 frame.
#[target_feature(enable = "bmi1,bmi2")]
pub(crate) unsafe fn oneshot_sponge_bmi<const RATE: usize, const OUT: usize>(
    data: &[u8],
    domain_sep: u8,
) -> [u8; OUT] {
    debug_assert!(RATE > 0 && RATE <= 200 && RATE % 8 == 0 && OUT <= RATE && OUT % 8 == 0);
    let mut state = [0u64; 25];
    let mut blocks = data.chunks_exact(RATE);
    for block in &mut blocks {
        xor_rate_block::<RATE>(&mut state, block);
        permute_bmi_inplace(&mut state);
    }
    let mut pos = 0usize;
    let mut words = blocks.remainder().chunks_exact(8);
    for w in &mut words {
        state[pos >> 3] ^= u64::from_le_bytes(w.try_into().unwrap());
        pos += 8;
    }
    for &b in words.remainder() {
        state[pos >> 3] ^= (b as u64) << ((pos & 7) << 3);
        pos += 1;
    }
    state[pos >> 3] ^= (domain_sep as u64) << ((pos & 7) << 3);
    let last = RATE - 1;
    state[last >> 3] ^= 0x80u64 << ((last & 7) << 3);
    permute_bmi_inplace(&mut state);
    let mut out = [0u8; OUT];
    for (i, dst) in out.chunks_exact_mut(8).enumerate() {
        dst.copy_from_slice(&state[i].to_le_bytes());
    }
    state.zeroize();
    out
}
