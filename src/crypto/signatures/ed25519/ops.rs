//! RFC 8032 Pure Ed25519 key generation, signing, and strict verification.

use crate::lowlevel::ct::ct_eq_32;
use crate::lowlevel::memory::Zeroize;
use super::point::ExtPoint;
use super::scalar;
use super::sha512::sha512;
use super::tables::scalarmult_base_ct;
use super::vartime::vartime_double_scalarmult;

/// Ed25519 secret signing key (clamped scalar, nonce prefix, cached public key).
/// Zeroizes secret scalar and nonce prefix on `Drop`.
pub struct Ed25519Secret {
    scalar: [u8; 32],
    prefix: [u8; 32],
    public: [u8; 32],
}

impl Drop for Ed25519Secret {
    fn drop(&mut self) {
        self.scalar.zeroize();
        self.prefix.zeroize();
    }
}

/// 32-byte compressed Ed25519 public verifying key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ed25519Public(pub [u8; 32]);

/// 64-byte Ed25519 signature (`R || S`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ed25519Sig(pub [u8; 64]);

impl Ed25519Public {
    /// Returns the raw 32-byte compressed public key.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Verifies `sig` over `msg` against this public key.
    #[inline]
    pub fn verify(&self, msg: &[u8], sig: &Ed25519Sig) -> bool {
        verify(self, msg, sig)
    }
}

impl Ed25519Sig {
    /// Returns the raw 64-byte signature.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl Ed25519Secret {
    /// Derives an RFC 8032 Ed25519 signing key from a 32-byte secret seed (constant-time).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut h = sha512(&[seed]);
        let mut scalar = [0u8; 32];
        let mut prefix = [0u8; 32];
        scalar.copy_from_slice(&h[..32]);
        prefix.copy_from_slice(&h[32..]);
        h.zeroize();

        scalar[0] &= 248;
        scalar[31] &= 127;
        scalar[31] |= 64;

        let public = scalarmult_base_ct(&scalar).encode();
        Self { scalar, prefix, public }
    }

    /// Returns the corresponding 32-byte compressed public key.
    #[inline]
    pub fn public_key(&self) -> Ed25519Public {
        Ed25519Public(self.public)
    }

    /// Signs `msg` deterministically per RFC 8032 Section 5.1.6 (100% constant-time).
    pub fn sign(&self, msg: &[u8]) -> Ed25519Sig {
        let mut r_hash = sha512(&[&self.prefix, msg]);
        let mut r = scalar::reduce_64(&r_hash);
        r_hash.zeroize();

        let r_enc = scalarmult_base_ct(&r).encode();
        let k_hash = sha512(&[&r_enc, &self.public, msg]);
        let k = scalar::reduce_64(&k_hash);
        let s = scalar::mul_add(&k, &self.scalar, &r);
        r.zeroize();

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_enc);
        sig[32..].copy_from_slice(&s);
        Ed25519Sig(sig)
    }
}

/// Verifies an RFC 8032 Ed25519 signature strictly (`S < L`, canonical `A` and `R`).
/// Uses Strauss/Shamir double-scalar multiplication on public values (`[s]B + [k](-A) == R`).
pub fn verify(pk: &Ed25519Public, msg: &[u8], sig: &Ed25519Sig) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig.0[..32]);
    s_bytes.copy_from_slice(&sig.0[32..]);

    if !scalar::is_canonical(&s_bytes) {
        return false;
    }
    let a_pt = match ExtPoint::decode(&pk.0) {
        Some(p) if !p.is_small_order() => p,
        _ => return false,
    };

    let k_hash = sha512(&[&r_bytes, &pk.0, msg]);
    let k = scalar::reduce_64(&k_hash);

    // Check `[s]B - [k]A == R` by canonical encoding comparison:
    // succeeds iff `r_bytes` is the canonical encoding of `[s]B + [k](-A)`.
    let computed_r = vartime_double_scalarmult(&k, &a_pt.neg(), &s_bytes);
    ct_eq_32(&computed_r.encode(), &r_bytes)
}
