//! Internal 4-way sponge byte-lane absorption, padding, and extraction helpers.

use crate::lowlevel::memory::zeroize::Zeroize;

use super::shake_x4::keccak_f1600_x4;
use super::state::keccak_f1600;

#[inline(always)]
pub(crate) fn zeroize_states(states: &mut [[u64; 25]; 4]) {
    for st in states.iter_mut() {
        st.zeroize();
    }
}

#[inline(always)]
pub(crate) fn xor_block(state: &mut [u64; 25], data: &[u8]) {
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let lane = u64::from_le_bytes([
            data[i], data[i + 1], data[i + 2], data[i + 3],
            data[i + 4], data[i + 5], data[i + 6], data[i + 7],
        ]);
        state[i >> 3] ^= lane;
        i += 8;
    }
    while i < data.len() {
        state[i >> 3] ^= (data[i] as u64) << ((i & 7) << 3);
        i += 1;
    }
}

#[inline(always)]
pub(crate) fn pad_shake<const RATE: usize>(state: &mut [u64; 25], pos: usize) {
    state[pos >> 3] ^= 0x1Fu64 << ((pos & 7) << 3);
    let last = RATE - 1;
    state[last >> 3] ^= 0x80u64 << ((last & 7) << 3);
}

#[inline(always)]
pub(crate) fn extract_bytes(state: &[u64; 25], dst: &mut [u8]) {
    let mut i = 0usize;
    while i + 8 <= dst.len() {
        dst[i..i + 8].copy_from_slice(&state[i >> 3].to_le_bytes());
        i += 8;
    }
    while i < dst.len() {
        dst[i] = (state[i >> 3] >> ((i & 7) << 3)) as u8;
        i += 1;
    }
}

pub(crate) fn absorb_4_general<const RATE: usize>(inputs: [&[u8]; 4]) -> [[u64; 25]; 4] {
    let mut states = [[0u64; 25]; 4];
    let min_len = inputs[0]
        .len()
        .min(inputs[1].len())
        .min(inputs[2].len())
        .min(inputs[3].len());
    let shared_blocks = min_len / RATE;
    for b in 0..shared_blocks {
        let off = b * RATE;
        for k in 0..4 {
            xor_block(&mut states[k], &inputs[k][off..off + RATE]);
        }
        keccak_f1600_x4(&mut states);
    }
    let base = shared_blocks * RATE;
    for k in 0..4 {
        let mut pos = base;
        while pos + RATE <= inputs[k].len() {
            xor_block(&mut states[k], &inputs[k][pos..pos + RATE]);
            keccak_f1600(&mut states[k]);
            pos += RATE;
        }
        xor_block(&mut states[k], &inputs[k][pos..]);
        pad_shake::<RATE>(&mut states[k], inputs[k].len() - pos);
    }
    states
}

#[inline(always)]
pub(crate) fn absorb_4_fixed<const RATE: usize, const IN: usize>(
    inputs: &[[u8; IN]; 4],
) -> [[u64; 25]; 4] {
    let mut states = [[0u64; 25]; 4];
    let full_blocks = IN / RATE;
    let mut off = 0usize;
    for _ in 0..full_blocks {
        for k in 0..4 {
            xor_block(&mut states[k], &inputs[k][off..off + RATE]);
        }
        keccak_f1600_x4(&mut states);
        off += RATE;
    }
    for k in 0..4 {
        xor_block(&mut states[k], &inputs[k][off..]);
        pad_shake::<RATE>(&mut states[k], IN - off);
    }
    states
}

#[inline(always)]
pub(crate) fn squeeze_4_fixed<const RATE: usize, const OUT: usize>(
    states: &mut [[u64; 25]; 4],
) -> [[u8; OUT]; 4] {
    let mut out = [[0u8; OUT]; 4];
    let mut off = 0usize;
    while off < OUT {
        keccak_f1600_x4(states);
        let take = if OUT - off < RATE { OUT - off } else { RATE };
        for k in 0..4 {
            extract_bytes(&states[k], &mut out[k][off..off + take]);
        }
        off += take;
    }
    out
}
