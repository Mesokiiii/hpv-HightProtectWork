//! Pure portable scalar ChaCha20, HChaCha20, and quarter-round reference implementations.

use crate::lowlevel::arch::xor_in_place;
use crate::lowlevel::bits::endian::{load_u32_le, store_u32_le};
use crate::lowlevel::memory::zeroize::Zeroize;

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Performs one ChaCha20 ARX quarter-round in-place on `state[a, b, c, d]`.
#[inline(always)]
pub fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]); state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]); state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]); state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]); state[b] = (state[b] ^ state[c]).rotate_left(7);
}

#[inline(always)]
fn run_20_rounds(state: &mut [u32; 16]) {
    for _ in 0..10 {
        quarter_round(state, 0, 4, 8, 12); quarter_round(state, 1, 5, 9, 13);
        quarter_round(state, 2, 6, 10, 14); quarter_round(state, 3, 7, 11, 15);
        quarter_round(state, 0, 5, 10, 15); quarter_round(state, 1, 6, 11, 12);
        quarter_round(state, 2, 7, 8, 13); quarter_round(state, 3, 4, 9, 14);
    }
}

#[inline(always)]
fn init_key_words(state: &mut [u32; 16], key: &[u8; 32]) {
    state[0..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        state[4 + i] = load_u32_le(&key[i * 4..i * 4 + 4]);
    }
}

#[inline(always)]
pub(super) fn init_base_state(key: &[u8; 32], nonce: &[u8; 12]) -> [u32; 16] {
    let mut state = [0u32; 16];
    init_key_words(&mut state, key);
    state[13] = load_u32_le(&nonce[0..4]);
    state[14] = load_u32_le(&nonce[4..8]);
    state[15] = load_u32_le(&nonce[8..12]);
    state
}

/// Portable scalar single-block ChaCha20 (fallback and differential parity oracle).
pub(crate) fn chacha20_block_scalar(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = init_base_state(key, nonce);
    initial[12] = counter;
    let mut working = initial;
    run_20_rounds(&mut working);
    let mut out = [0u8; 64];
    for i in 0..16 {
        store_u32_le(&mut out[i * 4..i * 4 + 4], working[i].wrapping_add(initial[i]));
    }
    initial.zeroize();
    working.zeroize();
    out
}

/// Portable scalar HChaCha20 (fallback and differential parity oracle).
pub(crate) fn hchacha20_scalar(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut state = [0u32; 16];
    init_key_words(&mut state, key);
    for i in 0..4 {
        state[12 + i] = load_u32_le(&nonce16[i * 4..i * 4 + 4]);
    }
    run_20_rounds(&mut state);
    let mut subkey = [0u8; 32];
    for i in 0..4 {
        store_u32_le(&mut subkey[i * 4..i * 4 + 4], state[i]);
        store_u32_le(&mut subkey[16 + i * 4..20 + i * 4], state[12 + i]);
    }
    state.zeroize();
    subkey
}

/// Portable scalar ChaCha20 XOR (fallback and differential parity oracle).
pub(crate) fn chacha20_xor_scalar(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
    let (mut ctr, mut offset, mut block) = (counter, 0usize, [0u8; 64]);
    while offset < data.len() {
        block = chacha20_block_scalar(key, ctr, nonce);
        ctr = ctr.wrapping_add(1);
        let chunk_len = (data.len() - offset).min(64);
        xor_in_place(&mut data[offset..offset + chunk_len], &block[..chunk_len]);
        offset += chunk_len;
    }
    block.zeroize();
}
