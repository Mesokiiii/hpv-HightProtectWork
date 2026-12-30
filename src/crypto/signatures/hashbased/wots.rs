//! WOTS+ (Winternitz One-Time Signature Plus) over SHAKE256 (4-way AVX2 accelerated).
//! Parameters: `w = 16`, `n = 32`, `len1 = 64`, `len2 = 3`, `len = 67`.

use crate::crypto::hash::{shake256_x4_fixed, Shake256};
use crate::lowlevel::memory::Zeroize;
use super::wots_x4::{chain_batch_x4, derive_sk_all_x4};

pub const WOTS_N: usize = 32;
pub const WOTS_W: usize = 16;
pub const WOTS_LEN1: usize = 64;
pub const WOTS_LEN2: usize = 3;
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2;

pub(crate) const DOM_PRF: &[u8; 4] = b"WPR0";
pub(crate) const DOM_CHAIN: &[u8; 4] = b"WCH0";
pub(crate) const DOM_PK: &[u8; 4] = b"WPK0";

const PRF_IN_LEN: usize = 4 + 32 + 2 + 32;
const CHAIN_IN_LEN: usize = 4 + 32 + 3 + 32;
const PK_BUF_LEN: usize = 4 + 32 + 1 + WOTS_LEN * WOTS_N;

/// Converts a 32-byte digest into 64 base-16 digits plus 3 checksum digits.
pub fn msg_to_digits(msg_digest: &[u8; 32]) -> [u8; WOTS_LEN] {
    let mut digits = [0u8; WOTS_LEN];
    let mut csum: u32 = 0;
    for i in 0..32 {
        let hi = msg_digest[i] >> 4;
        let lo = msg_digest[i] & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (15 - hi as u32) + (15 - lo as u32);
    }
    digits[64] = ((csum >> 8) & 0x0f) as u8;
    digits[65] = ((csum >> 4) & 0x0f) as u8;
    digits[66] = (csum & 0x0f) as u8;
    digits
}

fn compress_pk(endpoints: &[[u8; 32]; WOTS_LEN], pub_seed: &[u8; 32], leaf_idx: u8) -> [u8; 32] {
    let mut xof = Shake256::new();
    xof.update(DOM_PK);
    xof.update(pub_seed);
    xof.update(&[leaf_idx]);
    for node in endpoints.iter() {
        xof.update(node);
    }
    let mut leaf = [0u8; 32];
    xof.finalize_xof().squeeze(&mut leaf);
    leaf
}

/// Derives 4 compressed WOTS+ leaf public keys (`leaf_base..leaf_base+4`) simultaneously
/// in full 4-way AVX2 lockstep (zero wasted lanes on PRF, chains, and PK compression).
pub(crate) fn wots_pk_4_leaves(
    sk_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    leaf_base: u8,
) -> [[u8; 32]; 4] {
    let mut prf_in = [[0u8; PRF_IN_LEN]; 4];
    let mut chain_in = [[0u8; CHAIN_IN_LEN]; 4];
    let mut pk_bufs = [[0u8; PK_BUF_LEN]; 4];

    for lane in 0..4 {
        let leaf_idx = leaf_base + (lane as u8);
        prf_in[lane][0..4].copy_from_slice(DOM_PRF);
        prf_in[lane][4..36].copy_from_slice(pub_seed);
        prf_in[lane][36] = leaf_idx;
        prf_in[lane][38..70].copy_from_slice(sk_seed);

        chain_in[lane][0..4].copy_from_slice(DOM_CHAIN);
        chain_in[lane][4..36].copy_from_slice(pub_seed);
        chain_in[lane][36] = leaf_idx;

        pk_bufs[lane][0..4].copy_from_slice(DOM_PK);
        pk_bufs[lane][4..36].copy_from_slice(pub_seed);
        pk_bufs[lane][36] = leaf_idx;
    }

    for chain_idx in 0..WOTS_LEN {
        for lane in 0..4 {
            prf_in[lane][37] = chain_idx as u8;
            chain_in[lane][37] = chain_idx as u8;
        }
        let mut cur = shake256_x4_fixed::<PRF_IN_LEN, 32>(&prf_in);
        for step in 0..((WOTS_W - 1) as u8) {
            for lane in 0..4 {
                chain_in[lane][38] = step;
                chain_in[lane][39..71].copy_from_slice(&cur[lane]);
            }
            let next = shake256_x4_fixed::<CHAIN_IN_LEN, 32>(&chain_in);
            cur.zeroize();
            cur = next;
        }
        let off = 37 + chain_idx * WOTS_N;
        for lane in 0..4 {
            pk_bufs[lane][off..off + WOTS_N].copy_from_slice(&cur[lane]);
        }
        cur.zeroize();
    }

    prf_in.zeroize();
    chain_in.zeroize();
    let out = shake256_x4_fixed::<PK_BUF_LEN, 32>(&pk_bufs);
    pk_bufs.zeroize();
    out
}

/// Derives the compressed 32-byte WOTS+ leaf public key for `leaf_idx`.
pub fn wots_pk_from_seed(sk_seed: &[u8; 32], pub_seed: &[u8; 32], leaf_idx: u8) -> [u8; 32] {
    let mut endpoints = derive_sk_all_x4(sk_seed, pub_seed, leaf_idx);
    let starts = [0u8; WOTS_LEN];
    let steps = [(WOTS_W - 1) as u8; WOTS_LEN];
    chain_batch_x4(&mut endpoints, &starts, &steps, pub_seed, leaf_idx);
    compress_pk(&endpoints, pub_seed, leaf_idx)
}

/// Produces a 67x32-byte WOTS+ signature over a 32-byte message digest.
pub fn wots_sign(
    sk_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    leaf_idx: u8,
    msg_digest: &[u8; 32],
) -> [[u8; 32]; WOTS_LEN] {
    let digits = msg_to_digits(msg_digest);
    let sk = derive_sk_all_x4(sk_seed, pub_seed, leaf_idx);
    super::wots_sign::sign_chains_ct_x4(sk, &digits, pub_seed, leaf_idx)
}

/// Recovers the compressed 32-byte WOTS+ leaf public key from a signature and digest.
pub fn wots_pk_from_sig(
    sig: &[[u8; 32]; WOTS_LEN],
    pub_seed: &[u8; 32],
    leaf_idx: u8,
    msg_digest: &[u8; 32],
) -> [u8; 32] {
    let digits = msg_to_digits(msg_digest);
    let mut rem = [0u8; WOTS_LEN];
    for i in 0..WOTS_LEN {
        rem[i] = ((WOTS_W - 1) as u8) - digits[i];
    }
    let mut endpoints = *sig;
    chain_batch_x4(&mut endpoints, &digits, &rem, pub_seed, leaf_idx);
    compress_pk(&endpoints, pub_seed, leaf_idx)
}
