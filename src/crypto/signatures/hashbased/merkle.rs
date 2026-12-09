//! Compact height-4 Merkle tree (16 leaves) over domain-separated SHAKE256.
//! Stored in a 1-indexed stack-allocated binary heap (`nodes[1]` = root).
//! Uses 4-way parallel `shake256_x4_fixed` for sibling-pair batches in `build_tree`.

use crate::crypto::hash::{shake256_x4_fixed, Shake256};
use crate::lowlevel::ct::ct_eq_32;
use super::super::SigError;

pub const MERKLE_HEIGHT: usize = 4;
pub const MERKLE_LEAVES: usize = 1 << MERKLE_HEIGHT;

const DOM_NODE: &[u8; 4] = b"MND0";
const NODE_IN_LEN: usize = 4 + 32 + 2 + 32 + 32;

/// 32-byte Merkle tree root commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MerkleRoot(pub [u8; 32]);

/// Complete height-4 Merkle tree stored as a 32-node heap (`nodes[1]` = root).
#[derive(Clone, Debug)]
pub struct MerkleTree {
    nodes: [[u8; 32]; 2 * MERKLE_LEAVES],
}

impl MerkleTree {
    /// Returns the 32-byte Merkle root.
    #[inline]
    pub fn root(&self) -> MerkleRoot {
        MerkleRoot(self.nodes[1])
    }
}

#[inline]
fn hash_node(
    pub_seed: &[u8; 32],
    level: u8,
    index: u8,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    let mut xof = Shake256::new();
    xof.update(DOM_NODE);
    xof.update(pub_seed);
    xof.update(&[level, index]);
    xof.update(left);
    xof.update(right);
    let mut out = [0u8; 32];
    xof.finalize_xof().squeeze(&mut out);
    out
}

/// Builds a complete Merkle tree over 16 WOTS+ leaf public keys (4-way parallel hashing).
pub fn build_tree(leaves: &[[u8; 32]; MERKLE_LEAVES], pub_seed: &[u8; 32]) -> MerkleTree {
    let mut nodes = [[0u8; 32]; 2 * MERKLE_LEAVES];
    nodes[MERKLE_LEAVES..2 * MERKLE_LEAVES].copy_from_slice(leaves);

    let mut bufs = [[0u8; NODE_IN_LEN]; 4];
    for lane in bufs.iter_mut() {
        lane[0..4].copy_from_slice(DOM_NODE);
        lane[4..36].copy_from_slice(pub_seed);
    }

    for level in 1..=MERKLE_HEIGHT {
        let count = 1usize << (MERKLE_HEIGHT - level);
        let base = count;
        let mut k = 0usize;
        while k + 4 <= count {
            for lane in 0..4 {
                let pos = base + k + lane;
                bufs[lane][36] = level as u8;
                bufs[lane][37] = (k + lane) as u8;
                bufs[lane][38..70].copy_from_slice(&nodes[2 * pos]);
                bufs[lane][70..102].copy_from_slice(&nodes[2 * pos + 1]);
            }
            let outs = shake256_x4_fixed::<NODE_IN_LEN, 32>(&bufs);
            nodes[base + k..base + k + 4].copy_from_slice(&outs);
            k += 4;
        }
        while k < count {
            let pos = base + k;
            nodes[pos] = hash_node(
                pub_seed,
                level as u8,
                k as u8,
                &nodes[2 * pos],
                &nodes[2 * pos + 1],
            );
            k += 1;
        }
    }
    MerkleTree { nodes }
}

/// Extracts the 4-sibling authentication path for `leaf_idx` in `0..16`.
pub fn auth_path(tree: &MerkleTree, leaf_idx: u8) -> Result<[[u8; 32]; MERKLE_HEIGHT], SigError> {
    if (leaf_idx as usize) >= MERKLE_LEAVES {
        return Err(SigError::LeafIndexOutOfRange);
    }
    let mut path = [[0u8; 32]; MERKLE_HEIGHT];
    let mut pos = MERKLE_LEAVES + (leaf_idx as usize);
    for slot in path.iter_mut() {
        *slot = tree.nodes[pos ^ 1];
        pos >>= 1;
    }
    Ok(path)
}

/// Recomputes the Merkle root from `leaf`, `leaf_idx`, and `path` and checks it in constant time.
pub fn verify_merkle_root(
    leaf: &[u8; 32],
    leaf_idx: u8,
    path: &[[u8; 32]; MERKLE_HEIGHT],
    pub_seed: &[u8; 32],
    expected_root: &MerkleRoot,
) -> bool {
    if (leaf_idx as usize) >= MERKLE_LEAVES {
        return false;
    }
    let mut node = *leaf;
    let mut idx = leaf_idx as usize;
    for (h, sibling) in path.iter().enumerate() {
        let level = (h + 1) as u8;
        let parent_idx = (idx >> 1) as u8;
        node = if (idx & 1) == 0 {
            hash_node(pub_seed, level, parent_idx, &node, sibling)
        } else {
            hash_node(pub_seed, level, parent_idx, sibling, &node)
        };
        idx >>= 1;
    }
    ct_eq_32(&node, &expected_root.0)
}
