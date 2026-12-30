//! Forward-secret symmetric chain ratchet with optional ML-KEM-1024 PCS re-keying.
//!
//! Each ratchet step advances the 256-bit chain key through the Dual-PRF
//! (`KMAC256` XOR `BLAKE3-KDF`), mixing in an optional fresh ML-KEM-1024 shared
//! secret for post-compromise security (PCS), and immediately zeroizes old material.

use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::crypto::envelope::combiner::dual_prf::{dual_prf_expand, MasterSecret};
use crate::crypto::envelope::combiner::session_keys::{
    derive_directional_keys, derive_raw_key_parts, DirectionalKeys,
};
use crate::lowlevel::memory::{SecretBuf, Zeroize};

const CTX_RATCHET_STEP: &str = "new_hpw v1 forward-secret ratchet-step";
const TAG_SYMMETRIC_ONLY: u8 = 0x00;
const TAG_WITH_KEM_PCS: u8 = 0x01;

/// Cached next-epoch outer ARX credentials (`arx_key`, `nonce_salt`) for spoof-proof
/// `FLAG_REKEY` pre-authentication before expanding `Aes256Gcm`. Zeroized on `Drop`.
pub(crate) struct PendingRxArx {
    pub(crate) epoch: u64,
    pub(crate) arx_key: SecretBuf<32>,
    pub(crate) nonce_salt: SecretBuf<12>,
}

impl PendingRxArx {
    #[inline]
    pub(crate) const fn new(
        epoch: u64,
        arx_key: SecretBuf<32>,
        nonce_salt: SecretBuf<12>,
    ) -> Self {
        Self { epoch, arx_key, nonce_salt }
    }
}

impl Zeroize for PendingRxArx {
    #[inline]
    fn zeroize(&mut self) {
        self.arx_key.zeroize();
        self.nonce_salt.zeroize();
        unsafe { write_volatile(&mut self.epoch as *mut u64, 0) };
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for PendingRxArx {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Non-mutating ratchet computation returning `(next_chain_key, epoch_master)`.
pub fn peek_ratchet_step(
    chain_key: &SecretBuf<32>,
    fresh_kem_ss: Option<&[u8; 32]>,
) -> (SecretBuf<32>, MasterSecret) {
    let mut info = SecretBuf::<33>::zeroed();
    let info_len = match fresh_kem_ss {
        Some(kem) => {
            let b = info.as_mut_bytes();
            b[0] = TAG_WITH_KEM_PCS;
            b[1..33].copy_from_slice(kem);
            33
        }
        None => {
            info.as_mut_bytes()[0] = TAG_SYMMETRIC_ONLY;
            1
        }
    };

    let mut okm = SecretBuf::<96>::zeroed();
    dual_prf_expand(
        chain_key.as_bytes(),
        CTX_RATCHET_STEP,
        &info.as_bytes()[..info_len],
        okm.as_mut_bytes(),
    );

    let mut next_chain = SecretBuf::<32>::zeroed();
    next_chain.as_mut_bytes().copy_from_slice(&okm.as_bytes()[0..32]);

    let mut master_buf = SecretBuf::<64>::zeroed();
    master_buf.as_mut_bytes().copy_from_slice(&okm.as_bytes()[32..96]);
    let epoch_master = MasterSecret::from_bytes(*master_buf.as_bytes());
    (next_chain, epoch_master)
}

/// Advances `chain_key` one forward-secret step, optionally mixing in a fresh
/// 32-byte ML-KEM-1024 shared secret (`fresh_kem_ss`), and IMMEDIATELY zeroizes
/// the previous chain key before returning the new epoch's 64-byte [`MasterSecret`].
pub fn ratchet_step(
    chain_key: &mut SecretBuf<32>,
    fresh_kem_ss: Option<&[u8; 32]>,
) -> MasterSecret {
    let (next_chain, epoch_master) = peek_ratchet_step(chain_key, fresh_kem_ss);
    chain_key.zeroize();
    chain_key.as_mut_bytes().copy_from_slice(next_chain.as_bytes());
    epoch_master
}

/// Derives only `(arx_key, nonce_salt)` for the next epoch without expanding `Aes256Gcm`.
pub(crate) fn peek_direction_arx(
    chain_key: &SecretBuf<32>,
    fresh_kem_ss: Option<&[u8; 32]>,
    dir_ctx: &str,
    next_epoch: u64,
) -> (SecretBuf<32>, SecretBuf<12>) {
    let (_next_chain, mut epoch_master) = peek_ratchet_step(chain_key, fresh_kem_ss);
    let (arx, _spn, salt) = derive_raw_key_parts(epoch_master.as_bytes(), dir_ctx, next_epoch);
    epoch_master.zeroize();
    (arx, salt)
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
