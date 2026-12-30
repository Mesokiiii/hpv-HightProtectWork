//! Pure hash-based post-quantum signatures (WOTS+ + height-4 Merkle tree over SHAKE256).

pub mod merkle;
pub mod pq_sig;
mod pq_sig_wire;
pub mod wots;
mod wots_sign;
mod wots_x4;

pub use merkle::{MerkleRoot, MerkleTree, MERKLE_HEIGHT, MERKLE_LEAVES};
pub use pq_sig::{verify, PqHashPublic, PqHashSecret, PqHashSig, PQ_SIG_LEN};
pub use wots::{WOTS_LEN, WOTS_N, WOTS_W};
