//! 4-way parallel Keccak-f[1600], SHAKE128, and SHAKE256 (AVX2 + scalar fallback).
//!
//! Executes four independent FIPS 202 sponges simultaneously in 256-bit YMM
//! lanes when AVX2 is available (runtime-dispatched via `cpu_features().avx2`),
//! falling back seamlessly to four lane-complemented scalar permutations.

use crate::lowlevel::memory::zeroize::Zeroize;

use super::shake::{SHAKE128_RATE, SHAKE256_RATE};
use super::state::keccak_f1600;
use super::x4_lanes::{
    absorb_4_fixed, absorb_4_general, extract_bytes, squeeze_4_fixed, zeroize_states,
};

/// Permutes four independent Keccak-f[1600] states in parallel.
///
/// Uses 4-way AVX2 YMM lanes when supported by the host CPU, with automatic
/// portable scalar fallback on non-AVX2 hardware.
#[inline]
pub fn keccak_f1600_x4(states: &mut [[u64; 25]; 4]) {
    #[cfg(target_arch = "x86_64")]
    if crate::lowlevel::arch::cpu_features().avx2 {
        unsafe { super::x4_avx2::keccak_f1600_x4_avx2(states) };
        return;
    }
    for st in states.iter_mut() {
        keccak_f1600(st);
    }
}

/// 4-way parallel streaming SHAKE128 XOF for lockstep block squeezing
/// (e.g., ML-KEM-1024 `SampleNTT` generating 4 matrix polynomials at once).
#[repr(C, align(64))]
pub struct Shake128X4 {
    states: [[u64; 25]; 4],
}

impl Shake128X4 {
    /// Absorbs four independent inputs (arbitrary lengths) and applies SHAKE128 padding.
    #[inline]
    pub fn absorb_4(inputs: [&[u8]; 4]) -> Self {
        Self { states: absorb_4_general::<SHAKE128_RATE>(inputs) }
    }

    /// Zero-branch fast absorb for four equal fixed-length inputs (e.g., ML-KEM `IN = 34`).
    #[inline]
    pub fn absorb_fixed<const IN: usize>(inputs: &[[u8; IN]; 4]) -> Self {
        Self { states: absorb_4_fixed::<SHAKE128_RATE, IN>(inputs) }
    }

    /// Permutes all four lanes once and squeezes one full 168-byte SHAKE128 block per lane.
    #[inline]
    pub fn squeeze_blocks(&mut self, out: &mut [[u8; SHAKE128_RATE]; 4]) {
        keccak_f1600_x4(&mut self.states);
        for k in 0..4 {
            extract_bytes(&self.states[k], &mut out[k]);
        }
    }
}

impl Zeroize for Shake128X4 {
    #[inline]
    fn zeroize(&mut self) {
        zeroize_states(&mut self.states);
    }
}

impl Drop for Shake128X4 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Evaluates four independent SHAKE256 XOFs over arbitrary-length inputs in parallel.
#[inline]
pub fn shake256_x4<const OUT: usize>(inputs: [&[u8]; 4]) -> [[u8; OUT]; 4] {
    let mut states = absorb_4_general::<SHAKE256_RATE>(inputs);
    let out = squeeze_4_fixed::<SHAKE256_RATE, OUT>(&mut states);
    zeroize_states(&mut states);
    out
}

/// Zero-branch 4-way SHAKE256 for equal fixed-length inputs.
///
/// When `IN < 136 && OUT <= 136` (e.g., ML-KEM PRF `IN=33, OUT=128` or WOTS+
/// chains `IN=70/71/102, OUT=32`), executes in a single `keccak_f1600_x4` call.
/// Larger inputs (e.g., WOTS+ `compress_pk` `IN=2181`) run in 4-way lockstep.
#[inline]
pub fn shake256_x4_fixed<const IN: usize, const OUT: usize>(
    inputs: &[[u8; IN]; 4],
) -> [[u8; OUT]; 4] {
    let mut states = absorb_4_fixed::<SHAKE256_RATE, IN>(inputs);
    let out = squeeze_4_fixed::<SHAKE256_RATE, OUT>(&mut states);
    zeroize_states(&mut states);
    out
}
