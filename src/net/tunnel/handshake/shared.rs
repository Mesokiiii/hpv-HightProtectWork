//! Shared cryptographic handshake transcript, Dual-PRF combiner, and KMAC256
//! confirmation tag derivation used identically by initiator and responder.

use std::sync::OnceLock;
use std::time::Instant;

use crate::crypto::envelope::combiner::dual_prf::{
    combine_hybrid_secrets, dual_prf_expand, MasterSecret,
};
use crate::crypto::envelope::combiner::transcript::Transcript;
use crate::crypto::hash::kmac256_32;
use crate::lowlevel::memory::SecretBuf;

use super::wire::{CONFIRM_MAC_LEN, MLKEM1024_CT_LEN, NONCE_LEN, X25519_PK_LEN};

const TRANSCRIPT_PROTOCOL: &[u8] = b"new_hpw.pq_tunnel.handshake.v1";
const CONFIRM_KEY_CONTEXT: &str = "new_hpw v1 pq-tunnel server-confirm";
const CONFIRM_KMAC_CUSTOM: &[u8] = b"NHPW-V1-CONFIRM";

static MONOTONIC_ORIGIN: OnceLock<Instant> = OnceLock::new();

/// Returns strictly monotonic seconds elapsed since process tunnel epoch start.
#[inline]
pub fn monotonic_secs() -> u64 {
    MONOTONIC_ORIGIN.get_or_init(Instant::now).elapsed().as_secs()
}

/// Computes the dual-hash (SHA3-512 + BLAKE3) 64-byte handshake transcript hash
/// covering the exact `ClientHello` wire bytes and the server's public handshake fields.
pub fn compute_transcript_hash(
    client_hello_wire: &[u8],
    server_x25519_pk: &[u8; X25519_PK_LEN],
    mlkem1024_ct: &[u8; MLKEM1024_CT_LEN],
    server_nonce: &[u8; NONCE_LEN],
) -> [u8; 64] {
    let mut transcript = Transcript::new(TRANSCRIPT_PROTOCOL);
    transcript.absorb(b"client_hello", client_hello_wire);
    transcript.absorb(b"server_x25519_pk", server_x25519_pk);
    transcript.absorb(b"mlkem1024_ct", mlkem1024_ct);
    transcript.absorb(b"server_nonce", server_nonce);
    let (sha3_digest, blake3_digest) = transcript.finalize_dual();
    Transcript::fold_dual(&sha3_digest, &blake3_digest)
}

/// Runs the Dual-PRF Hybrid Combiner (`X25519 + ML-KEM-1024 + PSK + transcript`)
/// and derives the 32-byte KMAC256 server confirmation tag.
pub fn derive_master_and_confirm(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    psk: &[u8; 32],
    transcript_hash: &[u8; 64],
) -> (MasterSecret, [u8; CONFIRM_MAC_LEN]) {
    let master = combine_hybrid_secrets(x25519_ss, mlkem_ss, psk, transcript_hash);
    let mut confirm_key = SecretBuf::<32>::zeroed();
    dual_prf_expand(
        master.as_bytes(),
        CONFIRM_KEY_CONTEXT,
        transcript_hash,
        confirm_key.as_mut_bytes(),
    );
    let confirm_mac = kmac256_32(
        confirm_key.as_bytes(),
        CONFIRM_KMAC_CUSTOM,
        transcript_hash,
    );
    // `confirm_key` is automatically volatile-zeroized on drop.
    (master, confirm_mac)
}
