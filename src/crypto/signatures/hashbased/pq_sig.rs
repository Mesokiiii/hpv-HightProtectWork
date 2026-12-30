//! Post-Quantum Hash-Based Signature scheme (WOTS+ + Height-4 Merkle Tree over SHAKE256).
//! Security depends solely on SHAKE256 preimage and collision resistance.

use core::sync::atomic::{AtomicU16, Ordering};

use crate::crypto::hash::Shake256;
use crate::lowlevel::memory::Zeroize;
use super::super::SigError;
use super::merkle::{auth_path, build_tree, MerkleTree, MERKLE_LEAVES};
use super::pq_sig_wire::hash_msg;
use super::wots::{wots_pk_4_leaves, wots_sign};

pub use super::pq_sig_wire::{verify, PqHashSig, PQ_SIG_LEN};

const DOM_KEYGEN: &[u8] = b"NHPW-PQ-KEYGEN-V1";

/// Hash-based PQ secret key (WOTS+ master seed, cached Merkle tree, atomic leaf-use bitmap).
/// Zeroizes secret seed and marks all leaves used on `Drop`.
pub struct PqHashSecret {
    sk_seed: [u8; 32],
    pub_seed: [u8; 32],
    tree: MerkleTree,
    used_mask: AtomicU16,
}

impl Drop for PqHashSecret {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.used_mask.store(u16::MAX, Ordering::SeqCst);
    }
}

/// 64-byte PQ hash-based public key (`merkle_root[0..32] || pub_seed[32..64]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqHashPublic(pub [u8; 64]);

impl PqHashSecret {
    /// Deterministically generates a 16-leaf Merkle WOTS+ signing key from a 32-byte seed.
    pub fn keygen(seed: &[u8; 32]) -> Self {
        let mut xof = Shake256::new();
        xof.update(DOM_KEYGEN);
        xof.update(seed);
        let mut mat = [0u8; 64];
        xof.finalize_xof().squeeze(&mut mat);

        let mut sk_seed = [0u8; 32];
        let mut pub_seed = [0u8; 32];
        sk_seed.copy_from_slice(&mat[..32]);
        pub_seed.copy_from_slice(&mat[32..]);
        mat.zeroize();

        let mut leaves = [[0u8; 32]; MERKLE_LEAVES];
        for base in (0..MERKLE_LEAVES).step_by(4) {
            let group = wots_pk_4_leaves(&sk_seed, &pub_seed, base as u8);
            leaves[base..base + 4].copy_from_slice(&group);
        }
        Self {
            tree: build_tree(&leaves, &pub_seed),
            sk_seed,
            pub_seed,
            used_mask: AtomicU16::new(0),
        }
    }

    /// Returns the 64-byte public verifying key (`root || pub_seed`).
    pub fn public_key(&self) -> PqHashPublic {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.tree.root().0);
        out[32..].copy_from_slice(&self.pub_seed);
        PqHashPublic(out)
    }

    /// Atomically marks `leaf_idx` as used, rejecting out-of-range or previously used leaves.
    pub(crate) fn claim_leaf(&self, leaf_idx: u8) -> Result<(), SigError> {
        if (leaf_idx as usize) >= MERKLE_LEAVES {
            return Err(SigError::LeafIndexOutOfRange);
        }
        let bit = 1u16 << leaf_idx;
        if (self.used_mask.fetch_or(bit, Ordering::AcqRel) & bit) != 0 {
            return Err(SigError::LeafAlreadyUsed);
        }
        Ok(())
    }

    /// Atomically claims the lowest unused leaf index in `0..16`.
    pub(crate) fn claim_next_leaf(&self) -> Result<u8, SigError> {
        let mut cur = self.used_mask.load(Ordering::Acquire);
        loop {
            let avail = !cur;
            if avail == 0 {
                return Err(SigError::LeavesExhausted);
            }
            let leaf = avail.trailing_zeros() as u8;
            let bit = 1u16 << leaf;
            match self.used_mask.compare_exchange_weak(
                cur,
                cur | bit,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(leaf),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns the number of unused one-time Merkle leaves remaining in this key instance.
    #[inline]
    pub(crate) fn remaining_leaves(&self) -> u8 {
        (!self.used_mask.load(Ordering::Acquire)).count_ones() as u8
    }

    /// Signs `msg` using a leaf already claimed via `claim_leaf` or `claim_next_leaf`.
    pub(crate) fn sign_claimed_leaf(&self, leaf_idx: u8, msg: &[u8]) -> Result<PqHashSig, SigError> {
        let digest = hash_msg(&self.pub_seed, leaf_idx, msg);
        let wots_sig = wots_sign(&self.sk_seed, &self.pub_seed, leaf_idx, &digest);
        let path = auth_path(&self.tree, leaf_idx)?;
        Ok(PqHashSig { leaf_idx, wots_sig, auth_path: path })
    }

    /// Signs `msg` using the one-time WOTS+ key at `leaf_idx` (`0..16`), rejecting reuse.
    pub fn sign(&self, leaf_idx: u8, msg: &[u8]) -> Result<PqHashSig, SigError> {
        self.claim_leaf(leaf_idx)?;
        self.sign_claimed_leaf(leaf_idx, msg)
    }
}
