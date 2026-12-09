//! RFC 7748 X25519 secret/public key types and contributory Diffie-Hellman.

use core::fmt;

use crate::lowlevel::{ct_eq_32, ct_is_zero_32, Zeroize};

use super::ladder::{x25519_base, x25519_scalarmult};

/// Error returned by X25519 key agreement when the shared secret is invalid.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum X25519Error {
    /// Peer public key is a low-order Curve25519 point producing an all-zero shared secret.
    LowOrderPoint,
}

impl fmt::Display for X25519Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            X25519Error::LowOrderPoint => {
                f.write_str("x25519 peer public key yielded all-zero low-order shared secret")
            }
        }
    }
}

impl std::error::Error for X25519Error {}

/// X25519 public key (32-byte little-endian Montgomery u-coordinate).
#[derive(Copy, Clone, Debug)]
pub struct X25519Public(pub [u8; 32]);

impl X25519Public {
    /// Wrap a 32-byte little-endian u-coordinate as an X25519 public key.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 32-byte public key.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Copy out the underlying 32-byte public key.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl PartialEq for X25519Public {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_32(&self.0, &other.0)
    }
}

impl Eq for X25519Public {}

/// X25519 secret scalar with automatic volatile zeroization on drop.
pub struct X25519Secret([u8; 32]);

impl X25519Secret {
    /// Construct an X25519 secret key from 32 uniform random bytes.
    /// Clamping is applied during scalar multiplication per RFC 7748 section 5.
    #[inline]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte secret key material.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive the corresponding X25519 public key `X25519(self, 9)`.
    #[inline]
    pub fn public_key(&self) -> X25519Public {
        X25519Public(x25519_base(&self.0))
    }

    /// Perform RFC 7748 Diffie-Hellman with `peer`.
    ///
    /// Rejects all-zero shared secrets (low-order / non-contributory peer points)
    /// in constant time as required by RFC 7748 section 6.1.
    pub fn diffie_hellman(&self, peer: &X25519Public) -> Result<[u8; 32], X25519Error> {
        let mut shared = x25519_scalarmult(&self.0, &peer.0);
        if ct_is_zero_32(&shared) {
            shared.zeroize();
            return Err(X25519Error::LowOrderPoint);
        }
        Ok(shared)
    }
}

impl Zeroize for X25519Secret {
    #[inline]
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for X25519Secret {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for X25519Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519Secret([REDACTED])")
    }
}
