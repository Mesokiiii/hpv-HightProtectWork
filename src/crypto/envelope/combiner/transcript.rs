//! Dual-hash handshake transcript accumulator (`SHA3-512` + `BLAKE3`).
//!
//! Accumulates length-prefixed, domain-separated handshake messages into two
//! cryptographically independent hash families (sponge Keccak + Merkle tree ARX).

use crate::crypto::hash::{Blake3Hasher, Sha3_512};

/// Default protocol transcript domain separation label for `new_hpw` v1.
pub const DEFAULT_PROTOCOL_LABEL: &[u8] = b"new_hpw.v1.pq-cascade.transcript";

const TRANSCRIPT_DOMAIN_PREFIX: &[u8] = b"NHPW-TRANSCRIPT-V1\0";

/// Dual-independent transcript accumulator binding handshake messages under
/// both `SHA3-512` and `BLAKE3`.
#[derive(Clone)]
pub struct Transcript {
    sha3: Sha3_512,
    blake3: Blake3Hasher,
}

impl Transcript {
    /// Creates a new domain-separated dual transcript initialized with `protocol_label`.
    pub fn new(protocol_label: &[u8]) -> Self {
        let mut sha3 = Sha3_512::new();
        let mut blake3 = Blake3Hasher::new();

        let len_bytes = u32::try_from(protocol_label.len())
            .expect("protocol label exceeds u32::MAX")
            .to_le_bytes();
        sha3.update(TRANSCRIPT_DOMAIN_PREFIX);
        sha3.update(&len_bytes);
        sha3.update(protocol_label);

        blake3.update(TRANSCRIPT_DOMAIN_PREFIX);
        blake3.update(&len_bytes);
        blake3.update(protocol_label);

        Self { sha3, blake3 }
    }

    /// Creates a transcript initialized with [`DEFAULT_PROTOCOL_LABEL`].
    #[inline]
    pub fn default_v1() -> Self {
        Self::new(DEFAULT_PROTOCOL_LABEL)
    }

    /// Absorbs a labeled handshake message with unambiguous length-prefix framing
    /// into both `SHA3-512` and `BLAKE3`.
    pub fn absorb(&mut self, label: &[u8], data: &[u8]) {
        let label_len = u32::try_from(label.len())
            .expect("transcript label exceeds u32::MAX")
            .to_le_bytes();
        let data_len = (data.len() as u64).to_le_bytes();

        self.sha3.update(&label_len);
        self.sha3.update(label);
        self.sha3.update(&data_len);
        self.sha3.update(data);

        self.blake3.update(&label_len);
        self.blake3.update(label);
        self.blake3.update(&data_len);
        self.blake3.update(data);
    }

    /// Absorbs a labeled `u64` integer in canonical little-endian byte order.
    #[inline]
    pub fn absorb_u64(&mut self, label: &[u8], value: u64) {
        self.absorb(label, &value.to_le_bytes());
    }

    /// Consumes the transcript and returns `(sha3_512_digest, blake3_digest)`.
    #[inline]
    pub fn finalize_dual(self) -> ([u8; 64], [u8; 32]) {
        let sha3_out = self.sha3.finalize();
        let blake3_out = self.blake3.finalize();
        (sha3_out, blake3_out)
    }

    /// Snapshots the current `(sha3_512_digest, blake3_digest)` without consuming `self`.
    #[inline]
    pub fn snapshot_dual(&self) -> ([u8; 64], [u8; 32]) {
        let sha3_out = self.sha3.clone().finalize();
        let blake3_out = self.blake3.finalize();
        (sha3_out, blake3_out)
    }

    /// Folds independent `SHA3-512` and `BLAKE3` digests into a unified 64-byte binding
    /// suitable for [`crate::crypto::envelope::combiner::combine_hybrid_secrets`].
    #[inline]
    pub fn fold_dual(sha3: &[u8; 64], blake3: &[u8; 32]) -> [u8; 64] {
        let mut out = *sha3;
        let mut i = 0;
        while i < 32 {
            out[i] ^= blake3[i];
            out[32 + i] ^= blake3[i].rotate_left(3);
            i += 1;
        }
        out
    }

    /// Consumes the transcript and returns the folded 64-byte dual-hash binding.
    #[inline]
    pub fn finalize_folded(self) -> [u8; 64] {
        let (s, b) = self.finalize_dual();
        Self::fold_dual(&s, &b)
    }
}

impl Default for Transcript {
    fn default() -> Self {
        Self::default_v1()
    }
}
