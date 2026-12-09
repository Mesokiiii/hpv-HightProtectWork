//! Forward-secret symmetric chain ratchet with optional ML-KEM-1024 PCS re-keying.
//!
//! Each ratchet step advances the 256-bit chain key through the Dual-PRF
//! (`KMAC256` XOR `BLAKE3-KDF`), mixing in an optional fresh ML-KEM-1024 shared
//! secret for post-compromise security (PCS), and immediately zeroizes old material.

use crate::crypto::envelope::combiner::dual_prf::{dual_prf_expand, MasterSecret};
use crate::crypto::envelope::combiner::session_keys::{derive_directional_keys, DirectionalKeys};
use crate::lowlevel::memory::{zeroize_slice, SecretBuf, Zeroize};

const CTX_RATCHET_STEP: &str = "new_hpw v1 forward-secret ratchet-step";
const TAG_SYMMETRIC_ONLY: u8 = 0x00;
const TAG_WITH_KEM_PCS: u8 = 0x01;

/// Non-mutating ratchet computation returning `(next_chain_key, epoch_master)`.
///
/// Used both by [`ratchet_step`] and by spoof-proof tentative RX epoch advancement
/// (where old keys are only overwritten after both AEAD tags authenticate).
pub fn peek_ratchet_step(
    chain_key: &SecretBuf<32>,
    fresh_kem_ss: Option<&[u8; 32]>,
) -> (SecretBuf<32>, MasterSecret) {
    let mut info = [0u8; 33];
    let info_slice: &[u8] = match fresh_kem_ss {
        Some(kem) => {
            info[0] = TAG_WITH_KEM_PCS;
            info[1..33].copy_from_slice(kem);
            &info[..33]
        }
        None => {
            info[0] = TAG_SYMMETRIC_ONLY;
            &info[..1]
        }
    };

    let mut okm = [0u8; 96];
    dual_prf_expand(chain_key.as_bytes(), CTX_RATCHET_STEP, info_slice, &mut okm);

    let mut next_chain = SecretBuf::<32>::zeroed();
    next_chain.as_mut_bytes().copy_from_slice(&okm[0..32]);

    let mut master_bytes = [0u8; 64];
    master_bytes.copy_from_slice(&okm[32..96]);
    let epoch_master = MasterSecret::from_bytes(master_bytes);

    zeroize_slice(&mut info);
    zeroize_slice(&mut okm);
    zeroize_slice(&mut master_bytes);

    (next_chain, epoch_master)
}

/// Advances `chain_key` one forward-secret step, optionally mixing in a fresh
/// 32-byte ML-KEM-1024 shared secret (`fresh_kem_ss`), and IMMEDIATELY zeroizes
/// the previous chain key before returning the new epoch's 64-byte [`MasterSecret`].
pub fn ratchet_step(
    chain_key: &mut SecretBuf<32>,
    fresh_kem_ss: Option<&[u8; 32]>,
) -> MasterSecret {
    let (mut next_chain, epoch_master) = peek_ratchet_step(chain_key, fresh_kem_ss);
    chain_key.zeroize();
    chain_key.as_mut_bytes().copy_from_slice(next_chain.as_bytes());
    next_chain.zeroize();
    epoch_master
}

/// Non-mutating single-direction ratchet returning `(next_chain_key, next_directional_keys)`
/// for `next_epoch` under directional domain context `dir_ctx`.
pub fn peek_direction_ratchet(
    chain_key: &SecretBuf<32>,
    fresh_kem_ss: Option<&[u8; 32]>,
    dir_ctx: &str,
    next_epoch: u64,
) -> (SecretBuf<32>, DirectionalKeys) {
    let (next_chain, mut epoch_master) = peek_ratchet_step(chain_key, fresh_kem_ss);
    let next_keys = derive_directional_keys(epoch_master.as_bytes(), dir_ctx, next_epoch);
    epoch_master.zeroize();
    (next_chain, next_keys)
}
