//! Constant-time 4-way parallel WOTS+ signing over SHAKE256.
//!
//! Runs all `WOTS_W - 1` (15) chain steps unconditionally across every chain and selects
//! each chain's signature output using branchless masking on `step + 1 == digits[c]`,
//! eliminating secret-dependent timing and lane-scheduling side channels.

use crate::crypto::hash::shake256_x4_fixed;
use crate::lowlevel::memory::Zeroize;
use super::wots::{DOM_CHAIN, WOTS_LEN, WOTS_W};

const CHAIN_IN_LEN: usize = 4 + 32 + 3 + 32;

/// Advances `sk` in constant time to produce the WOTS+ signature for `digits`,
/// zeroizing all intermediate chain outputs and input buffers before returning.
pub(crate) fn sign_chains_ct_x4(
    mut sk: [[u8; 32]; WOTS_LEN],
    digits: &[u8; WOTS_LEN],
    pub_seed: &[u8; 32],
    leaf_idx: u8,
) -> [[u8; 32]; WOTS_LEN] {
    let mut sig = sk;
    let mut bufs = [[0u8; CHAIN_IN_LEN]; 4];
    for lane in bufs.iter_mut() {
        lane[0..4].copy_from_slice(DOM_CHAIN);
        lane[4..36].copy_from_slice(pub_seed);
        lane[36] = leaf_idx;
    }

    let mut base = 0usize;
    while base < WOTS_LEN {
        for lane in 0..4 {
            let idx = (base + lane).min(WOTS_LEN - 1);
            bufs[lane][37] = idx as u8;
            bufs[lane][39..71].copy_from_slice(&sk[idx]);
        }
        for step in 0..((WOTS_W - 1) as u8) {
            for lane in 0..4 {
                bufs[lane][38] = step;
            }
            let mut outs = shake256_x4_fixed::<CHAIN_IN_LEN, 32>(&bufs);
            for lane in 0..4 {
                if base + lane < WOTS_LEN {
                    let idx = base + lane;
                    let diff = ((step + 1) ^ digits[idx]) as u16;
                    let mask = (diff.wrapping_sub(1) >> 8) as u8;
                    for j in 0..32 {
                        sig[idx][j] = (outs[lane][j] & mask) | (sig[idx][j] & !mask);
                    }
                }
                bufs[lane][39..71].copy_from_slice(&outs[lane]);
            }
            outs.zeroize();
        }
        base += 4;
    }

    bufs.zeroize();
    sk.zeroize();
    sig
}
