//! Dual Classical + Post-Quantum Hybrid Signature Suite (Ed25519 + WOTS+/Merkle SHAKE256).
//! Verification succeeds ONLY when BOTH the Ed25519 and hash-based PQ signatures verify.

use core::sync::atomic::{AtomicU8, Ordering};
use crate::crypto::hash::Shake256;
use crate::lowlevel::memory::Zeroize;
use super::ed25519::{self, Ed25519Public, Ed25519Secret, Ed25519Sig};
use super::hashbased::{self, PqHashPublic, PqHashSecret, PqHashSig, MERKLE_LEAVES, PQ_SIG_LEN};
use super::SigError;

/// Serialized byte length of `HybridVerifyingKey` (`32` Ed25519 + `64` PQ = `96`).
pub const HYBRID_PK_LEN: usize = 32 + 64;
/// Serialized byte length of `HybridSignature` (`64` Ed25519 + `2273` PQ = `2337`).
pub const HYBRID_SIG_LEN: usize = 64 + PQ_SIG_LEN;

const DOM_HYBRID_KEYGEN: &[u8] = b"NHPW-HYBRID-SIG-KEYGEN-V1";

/// Dual Ed25519 + Hash-Based PQ signing key with atomic one-time leaf counter.
pub struct HybridSigningKey {
    ed: Ed25519Secret,
    pq: PqHashSecret,
    next_leaf: AtomicU8,
}

impl Drop for HybridSigningKey {
    fn drop(&mut self) {
        self.next_leaf.store(MERKLE_LEAVES as u8, Ordering::SeqCst);
    }
}

/// Dual verifying key (`Ed25519Public` + `PqHashPublic`, 96 bytes serialized).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HybridVerifyingKey {
    pub ed25519: Ed25519Public,
    pub pq: PqHashPublic,
}

/// Dual signature (`Ed25519Sig` + `PqHashSig`, 2337 bytes serialized).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSignature {
    pub ed25519: Ed25519Sig,
    pub pq: PqHashSig,
}

impl HybridSigningKey {
    /// Derives independent Ed25519 and PQ sub-keys from a 32-byte master seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut xof = Shake256::new();
        xof.update(DOM_HYBRID_KEYGEN);
        xof.update(seed);
        let mut mat = [0u8; 64];
        xof.finalize_xof().squeeze(&mut mat);
        let (mut ed_seed, mut pq_seed) = ([0u8; 32], [0u8; 32]);
        ed_seed.copy_from_slice(&mat[..32]);
        pq_seed.copy_from_slice(&mat[32..]);
        mat.zeroize();
        let (ed, pq) = (Ed25519Secret::from_seed(&ed_seed), PqHashSecret::keygen(&pq_seed));
        ed_seed.zeroize();
        pq_seed.zeroize();
        Self { ed, pq, next_leaf: AtomicU8::new(0) }
    }

    #[inline]
    pub fn keygen(seed: &[u8; 32]) -> Self { Self::from_seed(seed) }

    #[inline]
    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey { ed25519: self.ed.public_key(), pq: self.pq.public_key() }
    }

    #[inline]
    pub fn remaining_leaves(&self) -> u8 {
        (MERKLE_LEAVES as u8).saturating_sub(self.next_leaf.load(Ordering::Acquire))
    }

    /// Signs `msg` using the next unused Merkle leaf atomically (`&self`, thread-safe).
    pub fn sign(&self, msg: &[u8]) -> Result<HybridSignature, SigError> {
        let leaf = self
            .next_leaf
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if (cur as usize) < MERKLE_LEAVES { Some(cur + 1) } else { None }
            })
            .map_err(|_| SigError::LeavesExhausted)?;
        self.sign_with_leaf(leaf, msg)
    }

    /// Signs `msg` using an explicit Merkle `leaf_idx` in `0..16`.
    pub fn sign_with_leaf(&self, leaf_idx: u8, msg: &[u8]) -> Result<HybridSignature, SigError> {
        Ok(HybridSignature { ed25519: self.ed.sign(msg), pq: self.pq.sign(leaf_idx, msg)? })
    }
}

impl HybridVerifyingKey {
    pub fn to_bytes(&self) -> [u8; HYBRID_PK_LEN] {
        let mut out = [0u8; HYBRID_PK_LEN];
        out[..32].copy_from_slice(&self.ed25519.0);
        out[32..].copy_from_slice(&self.pq.0);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SigError> {
        if bytes.len() != HYBRID_PK_LEN { return Err(SigError::InvalidEncoding); }
        let (mut ed, mut pq) = ([0u8; 32], [0u8; 64]);
        ed.copy_from_slice(&bytes[..32]);
        pq.copy_from_slice(&bytes[32..]);
        Ok(Self { ed25519: Ed25519Public(ed), pq: PqHashPublic(pq) })
    }

    /// Verifies `sig` over `msg`; returns `true` ONLY if BOTH Ed25519 and PQ verify.
    #[inline]
    pub fn verify(&self, msg: &[u8], sig: &HybridSignature) -> bool { verify(self, msg, sig) }

    #[inline]
    pub fn verify_strict(&self, msg: &[u8], sig: &HybridSignature) -> Result<(), SigError> {
        if verify(self, msg, sig) { Ok(()) } else { Err(SigError::VerificationFailed) }
    }
}

impl HybridSignature {
    pub fn to_bytes(&self) -> [u8; HYBRID_SIG_LEN] {
        let mut out = [0u8; HYBRID_SIG_LEN];
        out[..64].copy_from_slice(&self.ed25519.0);
        out[64..].copy_from_slice(&self.pq.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SigError> {
        if bytes.len() != HYBRID_SIG_LEN { return Err(SigError::InvalidEncoding); }
        let mut ed = [0u8; 64];
        ed.copy_from_slice(&bytes[..64]);
        Ok(Self { ed25519: Ed25519Sig(ed), pq: PqHashSig::from_bytes(&bytes[64..])? })
    }
}

/// Verifies a hybrid signature: succeeds ONLY if BOTH Ed25519 and PQ hash signatures pass.
pub fn verify(vk: &HybridVerifyingKey, msg: &[u8], sig: &HybridSignature) -> bool {
    ed25519::verify(&vk.ed25519, msg, &sig.ed25519) & hashbased::verify(&vk.pq, msg, &sig.pq)
}
