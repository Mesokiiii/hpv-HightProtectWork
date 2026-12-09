//! Compile-time Tier A client X25519 link keypairs indexed by key epoch.
//!
//! Tier A (`newhpw://crypt1/...`) is a compact invite/link obfuscation & authenticity
//! envelope targeting a client epoch key; full post-quantum confidentiality for
//! subscription payloads is provided by Tier B (`ML-KEM-1024 + X25519`).

use crate::crypto::classical::x25519::x25519_base;
use crate::lowlevel::memory::Zeroize;

/// Active Tier A client link key epoch baked into this binary build.
pub const CLIENT_LINK_EPOCH: u16 = 1;

/// Compile-time Tier A epoch-1 X25519 scalar material (RFC 7748 clamped by `x25519_base`).
const EPOCH_1_X25519_SK: [u8; 32] = [
    0x48, 0x50, 0x57, 0x31, 0x9A, 0xC3, 0x7E, 0x2B,
    0x61, 0xD4, 0x0F, 0x88, 0xE5, 0x19, 0xA2, 0x3C,
    0x77, 0xB0, 0x54, 0xF1, 0x29, 0x6E, 0x8D, 0xC6,
    0x13, 0x4A, 0x95, 0x0E, 0xDF, 0x62, 0x37, 0x5B,
];

/// Returns the client Tier A X25519 secret scalar for `epoch`, if known.
#[inline]
pub fn client_tier_a_secret(epoch: u16) -> Option<[u8; 32]> {
    match epoch {
        CLIENT_LINK_EPOCH => Some(EPOCH_1_X25519_SK),
        _ => None,
    }
}

/// Derives the corresponding 32-byte X25519 public key for Tier A `epoch`, if known.
#[inline]
pub fn client_tier_a_public(epoch: u16) -> Option<[u8; 32]> {
    let mut sk = client_tier_a_secret(epoch)?;
    let pk = x25519_base(&sk);
    sk.zeroize();
    Some(pk)
}
