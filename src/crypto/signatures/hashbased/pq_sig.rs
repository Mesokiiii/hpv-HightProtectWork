//! Post-Quantum Hash-Based Signature scheme (WOTS+ + Height-4 Merkle Tree over SHAKE256).
//! Security depends solely on SHAKE256 preimage and collision resistance.

use crate::crypto::hash::Shake256;
use crate::lowlevel::memory::Zeroize;
use super::super::SigError;
use super::merkle::{
    auth_path, build_tree, verify_merkle_root, MerkleRoot, MerkleTree, MERKLE_HEIGHT, MERKLE_LEAVES,
};
use super::wots::{wots_pk_4_leaves, wots_pk_from_sig, wots_sign, WOTS_LEN, WOTS_N};

/// Compact serialized byte length of a `PqHashSig`: `1 + 67*32 + 4*32 = 2273`.
pub const PQ_SIG_LEN: usize = 1 + WOTS_LEN * WOTS_N + MERKLE_HEIGHT * 32;

const DOM_KEYGEN: &[u8] = b"NHPW-PQ-KEYGEN-V1";
const DOM_MSG: &[u8] = b"NHPW-PQ-MSG-V1";

/// Hash-based PQ secret key (WOTS+ master seed + cached Merkle tree). Zeroizes on `Drop`.
pub struct PqHashSecret {
    sk_seed: [u8; 32],
    pub_seed: [u8; 32],
    tree: MerkleTree,
}

impl Drop for PqHashSecret {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
    }
}

/// 64-byte PQ hash-based public key (`merkle_root[0..32] || pub_seed[32..64]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqHashPublic(pub [u8; 64]);

/// Compact hash-based PQ signature (`leaf_idx` + WOTS+ sig + Merkle auth path).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqHashSig {
    pub leaf_idx: u8,
    pub wots_sig: [[u8; 32]; WOTS_LEN],
    pub auth_path: [[u8; 32]; MERKLE_HEIGHT],
}

fn hash_msg(pub_seed: &[u8; 32], leaf_idx: u8, msg: &[u8]) -> [u8; 32] {
    let mut xof = Shake256::new();
    xof.update(DOM_MSG);
    xof.update(pub_seed);
    xof.update(&[leaf_idx]);
    xof.update(msg);
    let mut digest = [0u8; 32];
    xof.finalize_xof().squeeze(&mut digest);
    digest
}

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
        Self { tree: build_tree(&leaves, &pub_seed), sk_seed, pub_seed }
    }

    /// Returns the 64-byte public verifying key (`root || pub_seed`).
    pub fn public_key(&self) -> PqHashPublic {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.tree.root().0);
        out[32..].copy_from_slice(&self.pub_seed);
        PqHashPublic(out)
    }

    /// Signs `msg` using the one-time WOTS+ key at `leaf_idx` (`0..16`).
    pub fn sign(&self, leaf_idx: u8, msg: &[u8]) -> Result<PqHashSig, SigError> {
        if (leaf_idx as usize) >= MERKLE_LEAVES {
            return Err(SigError::LeafIndexOutOfRange);
        }
        let digest = hash_msg(&self.pub_seed, leaf_idx, msg);
        let wots_sig = wots_sign(&self.sk_seed, &self.pub_seed, leaf_idx, &digest);
        let path = auth_path(&self.tree, leaf_idx)?;
        Ok(PqHashSig { leaf_idx, wots_sig, auth_path: path })
    }
}

impl PqHashSig {
    /// Serializes the signature into its compact 2273-byte wire representation.
    pub fn to_bytes(&self) -> [u8; PQ_SIG_LEN] {
        let mut out = [0u8; PQ_SIG_LEN];
        out[0] = self.leaf_idx;
        let mut off = 1;
        for chunk in self.wots_sig.iter().chain(self.auth_path.iter()) {
            out[off..off + WOTS_N].copy_from_slice(chunk);
            off += WOTS_N;
        }
        out
    }

    /// Deserializes a compact 2273-byte wire signature and validates its leaf index.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SigError> {
        if bytes.len() != PQ_SIG_LEN {
            return Err(SigError::InvalidEncoding);
        }
        let leaf_idx = bytes[0];
        if (leaf_idx as usize) >= MERKLE_LEAVES {
            return Err(SigError::LeafIndexOutOfRange);
        }
        let mut wots_sig = [[0u8; 32]; WOTS_LEN];
        let mut path = [[0u8; 32]; MERKLE_HEIGHT];
        let mut off = 1;
        for chunk in wots_sig.iter_mut().chain(path.iter_mut()) {
            chunk.copy_from_slice(&bytes[off..off + WOTS_N]);
            off += WOTS_N;
        }
        Ok(Self { leaf_idx, wots_sig, auth_path: path })
    }
}

/// Verifies a hash-based PQ signature against `pk` and `msg`.
pub fn verify(pk: &PqHashPublic, msg: &[u8], sig: &PqHashSig) -> bool {
    if (sig.leaf_idx as usize) >= MERKLE_LEAVES {
        return false;
    }
    let mut root = [0u8; 32];
    let mut pub_seed = [0u8; 32];
    root.copy_from_slice(&pk.0[..32]);
    pub_seed.copy_from_slice(&pk.0[32..]);

    let digest = hash_msg(&pub_seed, sig.leaf_idx, msg);
    let leaf = wots_pk_from_sig(&sig.wots_sig, &pub_seed, sig.leaf_idx, &digest);
    verify_merkle_root(&leaf, sig.leaf_idx, &sig.auth_path, &pub_seed, &MerkleRoot(root))
}
