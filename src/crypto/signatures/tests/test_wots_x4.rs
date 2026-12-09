//! Bit-exact equivalence tests verifying 4-way parallel WOTS+ and Merkle tree hashing
//! produce byte-for-byte identical outputs to scalar SHAKE256 across all edge cases.

use crate::crypto::hash::Shake256;
use super::super::hashbased::{merkle, wots, MERKLE_HEIGHT, MERKLE_LEAVES, WOTS_LEN, WOTS_W};

fn ref_shake_chain(
    val: &[u8; 32],
    start: u8,
    steps: u8,
    pub_seed: &[u8; 32],
    leaf: u8,
    chain: u8,
) -> [u8; 32] {
    let mut cur = *val;
    for step in start..(start + steps) {
        let mut xof = Shake256::new();
        xof.update(b"WCH0");
        xof.update(pub_seed);
        xof.update(&[leaf, chain, step]);
        xof.update(&cur);
        xof.finalize_xof().squeeze(&mut cur);
    }
    cur
}

fn ref_sk_chain(sk_seed: &[u8; 32], pub_seed: &[u8; 32], leaf: u8, chain: u8) -> [u8; 32] {
    let mut xof = Shake256::new();
    xof.update(b"WPR0");
    xof.update(pub_seed);
    xof.update(&[leaf, chain]);
    xof.update(sk_seed);
    let mut out = [0u8; 32];
    xof.finalize_xof().squeeze(&mut out);
    out
}

fn ref_compress_pk(ep: &[[u8; 32]; WOTS_LEN], pub_seed: &[u8; 32], leaf: u8) -> [u8; 32] {
    let mut xof = Shake256::new();
    xof.update(b"WPK0");
    xof.update(pub_seed);
    xof.update(&[leaf]);
    for node in ep.iter() {
        xof.update(node);
    }
    let mut out = [0u8; 32];
    xof.finalize_xof().squeeze(&mut out);
    out
}

#[test]
fn wots_x4_bit_exact_with_scalar_reference() {
    let sk_seed = [0x17u8; 32];
    let pub_seed = [0x29u8; 32];

    let batch4 = wots::wots_pk_4_leaves(&sk_seed, &pub_seed, 4);
    for lane in 0..4u8 {
        let leaf = 4 + lane;
        let mut ref_ep = [[0u8; 32]; WOTS_LEN];
        for i in 0..WOTS_LEN {
            let sk_i = ref_sk_chain(&sk_seed, &pub_seed, leaf, i as u8);
            ref_ep[i] = ref_shake_chain(&sk_i, 0, (WOTS_W - 1) as u8, &pub_seed, leaf, i as u8);
        }
        let ref_pk = ref_compress_pk(&ref_ep, &pub_seed, leaf);
        assert_eq!(wots::wots_pk_from_seed(&sk_seed, &pub_seed, leaf), ref_pk);
        assert_eq!(batch4[lane as usize], ref_pk);
    }

    // Exercise all-zero, all-0xFF, and all-16-digit-buckets (0..=15) LPT scheduling.
    let digests: [[u8; 32]; 3] = [
        [0x00u8; 32],
        [0xffu8; 32],
        core::array::from_fn(|i| ((i as u8) << 4) | ((15 - (i & 15)) as u8)),
    ];
    for digest in &digests {
        let digits = wots::msg_to_digits(digest);
        let mut ref_sig = [[0u8; 32]; WOTS_LEN];
        for i in 0..WOTS_LEN {
            let sk_i = ref_sk_chain(&sk_seed, &pub_seed, 5, i as u8);
            ref_sig[i] = ref_shake_chain(&sk_i, 0, digits[i], &pub_seed, 5, i as u8);
        }
        let sig = wots::wots_sign(&sk_seed, &pub_seed, 5, digest);
        assert_eq!(sig, ref_sig);
        let recovered = wots::wots_pk_from_sig(&sig, &pub_seed, 5, digest);
        assert_eq!(recovered, batch4[1]);
    }
}

#[test]
fn merkle_x4_bit_exact_with_scalar_reference() {
    let pub_seed = [0x44u8; 32];
    let mut leaves = [[0u8; 32]; MERKLE_LEAVES];
    for (i, leaf) in leaves.iter_mut().enumerate() {
        leaf.fill((i as u8).wrapping_mul(11).wrapping_add(3));
    }
    let tree = merkle::build_tree(&leaves, &pub_seed);

    let mut nodes = [[0u8; 32]; 2 * MERKLE_LEAVES];
    nodes[MERKLE_LEAVES..].copy_from_slice(&leaves);
    for level in 1..=MERKLE_HEIGHT {
        let count = 1usize << (MERKLE_HEIGHT - level);
        for k in 0..count {
            let pos = count + k;
            let mut xof = Shake256::new();
            xof.update(b"MND0");
            xof.update(&pub_seed);
            xof.update(&[level as u8, k as u8]);
            xof.update(&nodes[2 * pos]);
            xof.update(&nodes[2 * pos + 1]);
            xof.finalize_xof().squeeze(&mut nodes[pos]);
        }
    }
    assert_eq!(tree.root().0, nodes[1]);
}
