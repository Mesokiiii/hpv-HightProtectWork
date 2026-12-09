//! BLAKE3 key derivation (KDF) and keyed message authentication (MAC).

use super::hasher::Blake3Hasher;

/// Derives arbitrary-length key material using BLAKE3 `derive_key` mode.
///
/// The `context` string should be hardcoded, globally unique, and application-specific
/// (e.g., `"new_hpw 2026-12-08 session-key"`).
#[inline]
pub fn blake3_derive_key(context: &str, key_material: &[u8], out: &mut [u8]) {
    let mut hasher = Blake3Hasher::new_derive_key(context);
    hasher.update(key_material);
    hasher.finalize_xof(out);
}

/// Convenience wrapper deriving a 32-byte key via BLAKE3 `derive_key` mode.
#[inline]
pub fn blake3_derive_key_32(context: &str, key_material: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    blake3_derive_key(context, key_material, &mut out);
    out
}

/// Computes a 32-byte BLAKE3 keyed MAC over `data` using a 32-byte `key`.
#[inline]
pub fn blake3_keyed_mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new_keyed(key);
    hasher.update(data);
    hasher.finalize()
}
