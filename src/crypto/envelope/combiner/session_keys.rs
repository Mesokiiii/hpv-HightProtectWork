//! Directional TX/RX session key derivation with cache-line alignment, precomputed
//! `Aes256Gcm` cipher state, and volatile zeroize.

use core::fmt;
use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::crypto::envelope::combiner::dual_prf::{dual_prf_expand, MasterSecret};
use crate::crypto::symmetric::aes::Aes256Gcm;
use crate::lowlevel::memory::{SecretBuf, Zeroize};

/// Domain contexts isolating Client->Server and Server->Client keys & ratchet chains.
pub const CTX_C2S_KEYS: &str = "new_hpw v1 session-keys initiator-to-responder";
pub const CTX_S2C_KEYS: &str = "new_hpw v1 session-keys responder-to-initiator";
pub const CTX_C2S_CHAIN: &str = "new_hpw v1 ratchet-chain initiator-to-responder";
pub const CTX_S2C_CHAIN: &str = "new_hpw v1 ratchet-chain responder-to-initiator";

/// Endpoint role determining TX/RX directional key assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Handshake initiator (client).
    Initiator,
    /// Handshake responder (server).
    Responder,
}

/// Cache-aligned directional cryptographic keys for one traffic direction and epoch.
///
/// Hot per-packet fields (`arx_key`, `nonce_salt`, `epoch`) sit in Cache Line 0, followed
/// by the precomputed [`Aes256Gcm`] cipher (round keys + GHASH tables; raw SPN key is
/// dropped and zeroized immediately after expansion). Zeroizes all state on `Drop`.
#[repr(C, align(64))]
pub struct DirectionalKeys {
    /// 256-bit key for outer XChaCha20-Poly1305 (ARX family).
    pub arx_key: SecretBuf<32>,
    /// 96-bit deterministic anti-reuse nonce salt.
    pub nonce_salt: SecretBuf<12>,
    /// Monotonic epoch bound to these keys.
    pub epoch: u64,
    /// Precomputed AES-256-GCM round keys & GHASH subkey powers (expanded once per epoch).
    pub(crate) aes_gcm: Aes256Gcm,
}

impl DirectionalKeys {
    /// Constructs directional keys from explicit buffers and precomputes `Aes256Gcm`.
    #[inline]
    pub fn from_parts(
        arx_key: SecretBuf<32>,
        spn_key: SecretBuf<32>,
        nonce_salt: SecretBuf<12>,
        epoch: u64,
    ) -> Self {
        let aes_gcm = Aes256Gcm::new(spn_key.as_bytes());
        Self { arx_key, nonce_salt, epoch, aes_gcm }
    }
}

impl Zeroize for DirectionalKeys {
    #[inline]
    fn zeroize(&mut self) {
        self.arx_key.zeroize();
        self.nonce_salt.zeroize();
        self.aes_gcm.zeroize();
        unsafe { write_volatile(&mut self.epoch as *mut u64, 0) };
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for DirectionalKeys {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for DirectionalKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectionalKeys")
            .field("arx_key", &"[REDACTED]")
            .field("nonce_salt", &"[REDACTED]")
            .field("epoch", &self.epoch)
            .field("aes_gcm", &"[REDACTED]")
            .finish()
    }
}

/// Returns the canonical domain context string for `(role, is_tx)` so that
/// Initiator TX matches Responder RX and Responder TX matches Initiator RX.
#[inline]
pub const fn direction_key_context(role: Role, is_tx: bool) -> &'static str {
    match (role, is_tx) {
        (Role::Initiator, true) | (Role::Responder, false) => CTX_C2S_KEYS,
        (Role::Responder, true) | (Role::Initiator, false) => CTX_S2C_KEYS,
    }
}

/// Derives raw `(arx_key, spn_key, nonce_salt)` without expanding `Aes256Gcm`.
pub(crate) fn derive_raw_key_parts(
    seed: &[u8],
    context: &str,
    epoch: u64,
) -> (SecretBuf<32>, SecretBuf<32>, SecretBuf<12>) {
    let mut okm = SecretBuf::<76>::zeroed();
    dual_prf_expand(seed, context, &epoch.to_le_bytes(), okm.as_mut_bytes());
    let mut arx = SecretBuf::<32>::zeroed();
    let mut spn = SecretBuf::<32>::zeroed();
    let mut salt = SecretBuf::<12>::zeroed();
    let b = okm.as_bytes();
    arx.as_mut_bytes().copy_from_slice(&b[0..32]);
    spn.as_mut_bytes().copy_from_slice(&b[32..64]);
    salt.as_mut_bytes().copy_from_slice(&b[64..76]);
    (arx, spn, salt)
}

/// Derives a single [`DirectionalKeys`] bundle from `seed` under `context` and `epoch`
/// using the Dual-PRF expander (`KMAC256` XOR `BLAKE3-KDF`).
pub fn derive_directional_keys(seed: &[u8], context: &str, epoch: u64) -> DirectionalKeys {
    let (arx, spn, salt) = derive_raw_key_parts(seed, context, epoch);
    DirectionalKeys::from_parts(arx, spn, salt, epoch)
}

/// Derives the `(tx_keys, rx_keys)` pair for `role` at `epoch` from `master`.
pub fn derive_session_pair(
    master: &MasterSecret,
    role: Role,
    epoch: u64,
) -> (DirectionalKeys, DirectionalKeys) {
    let c2s = derive_directional_keys(master.as_bytes(), CTX_C2S_KEYS, epoch);
    let s2c = derive_directional_keys(master.as_bytes(), CTX_S2C_KEYS, epoch);
    match role {
        Role::Initiator => (c2s, s2c),
        Role::Responder => (s2c, c2s),
    }
}

/// Derives independent directional `(tx_chain_key, rx_chain_key)` seeds from `master`.
pub fn derive_chain_pair(master: &MasterSecret, role: Role) -> (SecretBuf<32>, SecretBuf<32>) {
    let mut c2s = SecretBuf::<32>::zeroed();
    let mut s2c = SecretBuf::<32>::zeroed();
    dual_prf_expand(master.as_bytes(), CTX_C2S_CHAIN, b"init", c2s.as_mut_bytes());
    dual_prf_expand(master.as_bytes(), CTX_S2C_CHAIN, b"init", s2c.as_mut_bytes());
    match role {
        Role::Initiator => (c2s, s2c),
        Role::Responder => (s2c, c2s),
    }
}
