//! 4-way parallel AVX2 SHAKE256 acceleration engine for WOTS+ chains and 4-leaf keygen.
//! Produces bit-exact identical outputs to scalar SHAKE256 with ~4x fewer Keccak permutations.

use crate::crypto::hash::shake256_x4_fixed;
use crate::lowlevel::memory::Zeroize;
use super::wots::{DOM_CHAIN, DOM_PRF, WOTS_LEN, WOTS_W};

const PRF_IN_LEN: usize = 4 + 32 + 2 + 32;
const CHAIN_IN_LEN: usize = 4 + 32 + 3 + 32;

/// Derives all 67 secret WOTS+ chain seeds for `leaf_idx` in 17 calls to `shake256_x4_fixed`.
pub(crate) fn derive_sk_all_x4(
    sk_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    leaf_idx: u8,
) -> [[u8; 32]; WOTS_LEN] {
    let mut prf_in = [[0u8; PRF_IN_LEN]; 4];
    for lane in prf_in.iter_mut() {
        lane[0..4].copy_from_slice(DOM_PRF);
        lane[4..36].copy_from_slice(pub_seed);
        lane[36] = leaf_idx;
        lane[38..70].copy_from_slice(sk_seed);
    }

    let mut sk = [[0u8; 32]; WOTS_LEN];
    let mut base = 0usize;
    while base + 4 <= WOTS_LEN {
        for lane in 0..4 {
            prf_in[lane][37] = (base + lane) as u8;
        }
        let outs = shake256_x4_fixed::<PRF_IN_LEN, 32>(&prf_in);
        sk[base..base + 4].copy_from_slice(&outs);
        base += 4;
    }
    // Tail chains `64, 65, 66` (lane 3 duplicates chain 66 and is discarded).
    prf_in[0][37] = 64;
    prf_in[1][37] = 65;
    prf_in[2][37] = 66;
    prf_in[3][37] = 66;
    let mut tail = shake256_x4_fixed::<PRF_IN_LEN, 32>(&prf_in);
    sk[64] = tail[0];
    sk[65] = tail[1];
    sk[66] = tail[2];

    tail.zeroize();
    prf_in.zeroize();
    sk
}

/// Advances 67 independent WOTS+ chains in-place using Longest-Processing-Time-First (LPT)
/// 4-slot dynamic scheduling so all 4 AVX2 lanes stay saturated across variable step counts.
pub(crate) fn chain_batch_x4(
    vals: &mut [[u8; 32]; WOTS_LEN],
    starts: &[u8; WOTS_LEN],
    steps: &[u8; WOTS_LEN],
    pub_seed: &[u8; 32],
    leaf_idx: u8,
) {
    // O(67 + 16) counting sort of active chains (`steps[i] > 0`) by `steps[i]` descending.
    let mut counts = [0u8; WOTS_W];
    for &st in steps.iter() {
        debug_assert!((st as usize) < WOTS_W);
        if st > 0 {
            counts[st as usize] += 1;
        }
    }
    let mut offsets = [0u8; WOTS_W];
    let mut total = 0u8;
    for s in (1..WOTS_W).rev() {
        offsets[s] = total;
        total += counts[s];
    }
    let active_len = total as usize;
    if active_len == 0 {
        return;
    }
    let mut order = [0u8; WOTS_LEN];
    for (i, &st) in steps.iter().enumerate() {
        if st > 0 {
            let pos = offsets[st as usize] as usize;
            order[pos] = i as u8;
            offsets[st as usize] += 1;
        }
    }

    let mut bufs = [[0u8; CHAIN_IN_LEN]; 4];
    for lane in bufs.iter_mut() {
        lane[0..4].copy_from_slice(DOM_CHAIN);
        lane[4..36].copy_from_slice(pub_seed);
        lane[36] = leaf_idx;
    }

    let mut slot_chain = [0xFFu8; 4];
    let mut slot_step = [0u8; 4];
    let mut slot_end = [0u8; 4];
    let mut next = 0usize;
    let mut active = 0usize;

    for lane in 0..4 {
        if next < active_len {
            let c = order[next];
            next += 1;
            slot_chain[lane] = c;
            slot_step[lane] = starts[c as usize];
            slot_end[lane] = starts[c as usize] + steps[c as usize];
            bufs[lane][37] = c;
            bufs[lane][39..71].copy_from_slice(&vals[c as usize]);
            active += 1;
        }
    }

    while active > 0 {
        for lane in 0..4 {
            bufs[lane][38] = slot_step[lane];
        }
        let mut outs = shake256_x4_fixed::<CHAIN_IN_LEN, 32>(&bufs);
        for lane in 0..4 {
            let c = slot_chain[lane];
            if c == 0xFF {
                continue;
            }
            slot_step[lane] += 1;
            if slot_step[lane] == slot_end[lane] {
                vals[c as usize] = outs[lane];
                if next < active_len {
                    let nc = order[next];
                    next += 1;
                    slot_chain[lane] = nc;
                    slot_step[lane] = starts[nc as usize];
                    slot_end[lane] = starts[nc as usize] + steps[nc as usize];
                    bufs[lane][37] = nc;
                    bufs[lane][39..71].copy_from_slice(&vals[nc as usize]);
                } else {
                    slot_chain[lane] = 0xFF;
                    active -= 1;
                }
            } else {
                bufs[lane][39..71].copy_from_slice(&outs[lane]);
            }
        }
        outs.zeroize();
    }
    bufs.zeroize();
}
