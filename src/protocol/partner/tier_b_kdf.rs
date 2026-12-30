//! Shared constants, envelope type, and hybrid KDF for Tier B post-quantum envelopes.

use crate::crypto::envelope::combiner::combine_hybrid_secrets;
use crate::crypto::hash::blake3::blake3_derive_key_32;
use crate::crypto::hash::keccak::{sha3_256, Sha3_512};
use crate::lowlevel::memory::{SecretBuf, Zeroize};

use super::policy::PolicyFlags;

pub const TIER_B_MAGIC: &[u8; 4] = b"HPWC";
pub(super) const VER_1: u8 = 1;
pub(super) const FLAG_COMPRESSED: u8 = 0x01;
pub(super) const HDR_LEN: usize = 4 + 1 + 1 + 4 + 8 + 8 + 16 + 32 + 32 + 1568; // 1674
pub(super) const MAX_BODY_LEN: usize = 2 * 1024 * 1024;
pub(super) const MAX_BLOB_LEN: usize = HDR_LEN + MAX_BODY_LEN + 80;
pub(super) const MAX_CLOCK_SKEW_SECS: u64 = 300;
pub(super) const SIG_DOM: &[u8] = b"HPW-TIERB-V1";

/// Decoded and authenticated Tier B post-quantum subscription envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierBEnvelope {
    pub policy: PolicyFlags,
    pub provider_pk: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub challenge_echo: [u8; 16],
    pub body: Vec<u8>,
}

pub(super) fn derive_aead_kn(
    x_ss: &[u8; 32],
    kem_ss: &[u8; 32],
    hdr: &[u8],
    cli_x_pk: &[u8; 32],
    cli_ek: &[u8],
    challenge: &[u8; 16],
) -> (SecretBuf<32>, SecretBuf<12>) {
    let mut th = Sha3_512::new();
    th.update(b"HPW-TIERB-TRANSCRIPT-V1");
    th.update(hdr);
    th.update(cli_x_pk);
    th.update(&sha3_256(cli_ek));
    let transcript = th.finalize();
    let psk = SecretBuf::new(blake3_derive_key_32("HPW-TIERB-V1-CHALLENGE", challenge));
    let mut master = combine_hybrid_secrets(x_ss, kem_ss, psk.as_bytes(), &transcript);
    let key = SecretBuf::new(master.as_bytes()[..32].try_into().unwrap());
    let nonce = SecretBuf::new(master.as_bytes()[32..44].try_into().unwrap());
    master.zeroize();
    (key, nonce)
}
