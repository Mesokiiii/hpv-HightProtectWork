//! Dual-PRF Multi-Assumption Hybrid Key Combiner (`KMAC256` XOR `BLAKE3-KDF`).
//!
//! Security guarantee: the derived 512-bit [`MasterSecret`] remains indistinguishable
//! from uniform random even if an AI or quantum breakthrough breaks X25519, breaks
//! ML-KEM-1024, compromises one PRF family (Keccak/KMAC256 OR BLAKE3), or leaks the PSK
//! (provided at least one secret input and one PRF family remain unbroken).

use core::fmt;

use crate::crypto::hash::{blake3_derive_key, kmac256, Blake3Hasher};
use crate::lowlevel::memory::{zeroize_slice, SecretBuf, Zeroize};

/// Byte length of [`MasterSecret`] (512 bits = 256-bit post-quantum Grover security).
pub const MASTER_SECRET_LEN: usize = 64;

const KMAC_HYBRID_CUSTOM: &[u8] = b"new_hpw.v1.dual-prf.hybrid-combiner.kmac256";
const BLAKE3_HYBRID_CTX: &str = "new_hpw v1 dual-prf hybrid-combiner blake3";
const STACK_EXPAND_CAP: usize = 128;

/// Zeroizing 64-byte (512-bit) hybrid master secret derived by [`combine_hybrid_secrets`].
#[derive(PartialEq, Eq)]
pub struct MasterSecret(SecretBuf<MASTER_SECRET_LEN>);

impl MasterSecret {
    /// Wraps a raw 64-byte master secret into a zeroizing container.
    #[inline]
    pub const fn from_bytes(bytes: [u8; MASTER_SECRET_LEN]) -> Self {
        Self(SecretBuf::new(bytes))
    }

    /// Returns a reference to all 64 master secret bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; MASTER_SECRET_LEN] {
        self.0.as_bytes()
    }

    /// Returns the 32-byte root key half (`bytes[0..32]`).
    #[inline]
    pub fn root_key(&self) -> &[u8] {
        &self.0.as_bytes()[..32]
    }

    /// Returns the 32-byte initial chain key half (`bytes[32..64]`).
    #[inline]
    pub fn chain_key(&self) -> &[u8] {
        &self.0.as_bytes()[32..64]
    }

    /// Copies the 32-byte chain key half into an independent zeroizing [`SecretBuf`].
    #[inline]
    pub fn copy_chain_key(&self) -> SecretBuf<32> {
        let mut out = SecretBuf::<32>::zeroed();
        out.as_mut_bytes().copy_from_slice(&self.0.as_bytes()[32..64]);
        out
    }
}

impl Zeroize for MasterSecret {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for MasterSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSecret([REDACTED])")
    }
}

/// Combines X25519, ML-KEM-1024, pre-shared key, and 64-byte handshake transcript
/// through BOTH `KMAC256` and `BLAKE3-KDF`, XOR-combining their 64-byte outputs.
pub fn combine_hybrid_secrets(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    psk: &[u8; 32],
    transcript: &[u8; 64],
) -> MasterSecret {
    let mut ikm = [0u8; 160];
    ikm[0..32].copy_from_slice(x25519_ss);
    ikm[32..64].copy_from_slice(mlkem_ss);
    ikm[64..96].copy_from_slice(psk);
    ikm[96..160].copy_from_slice(transcript);

    let mut kmac_out = [0u8; MASTER_SECRET_LEN];
    let mut b3_out = [0u8; MASTER_SECRET_LEN];

    // PRF #1: NIST SP 800-185 KMAC256 keyed by all 3 secrets over full concatenated IKM.
    kmac256(&ikm[..96], KMAC_HYBRID_CUSTOM, &ikm, &mut kmac_out);

    // PRF #2: BLAKE3-KDF over full concatenated IKM with domain separation.
    blake3_derive_key(BLAKE3_HYBRID_CTX, &ikm, &mut b3_out);

    let mut combined = SecretBuf::<MASTER_SECRET_LEN>::zeroed();
    let dst = combined.as_mut_bytes();
    let mut i = 0;
    while i < MASTER_SECRET_LEN {
        dst[i] = kmac_out[i] ^ b3_out[i];
        i += 1;
    }

    zeroize_slice(&mut ikm);
    zeroize_slice(&mut kmac_out);
    zeroize_slice(&mut b3_out);

    MasterSecret(combined)
}

/// Expands `secret` + `info` under domain `context` into `out` using Dual-PRF
/// (`KMAC256` XOR `BLAKE3-KDF`), zeroizing all intermediate buffers before returning.
pub fn dual_prf_expand(secret: &[u8], context: &str, info: &[u8], out: &mut [u8]) {
    if out.is_empty() {
        return;
    }

    // PRF #1: KMAC256 directly into `out`.
    kmac256(secret, context.as_bytes(), info, out);

    // PRF #2: Streaming BLAKE3-KDF with unambiguous length framing.
    let mut b3 = Blake3Hasher::new_derive_key(context);
    b3.update(&(secret.len() as u64).to_le_bytes());
    b3.update(secret);
    b3.update(&(info.len() as u64).to_le_bytes());
    b3.update(info);

    if out.len() <= STACK_EXPAND_CAP {
        let mut tmp = [0u8; STACK_EXPAND_CAP];
        let slice = &mut tmp[..out.len()];
        b3.finalize_xof(slice);
        for (dst, src) in out.iter_mut().zip(slice.iter()) {
            *dst ^= *src;
        }
        zeroize_slice(slice);
    } else {
        let mut tmp = vec![0u8; out.len()];
        b3.finalize_xof(&mut tmp);
        for (dst, src) in out.iter_mut().zip(tmp.iter()) {
            *dst ^= *src;
        }
        zeroize_slice(&mut tmp);
    }
}
