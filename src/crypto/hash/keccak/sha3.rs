//! FIPS 202 SHA3-256 and SHA3-512 cryptographic hash functions.

use super::sponge::Sponge;

/// Sponge absorption rate in bytes for SHA3-256 (1600 - 512 = 1088 bits).
pub const SHA3_256_RATE: usize = 136;
/// Sponge absorption rate in bytes for SHA3-512 (1600 - 1024 = 576 bits).
pub const SHA3_512_RATE: usize = 72;
/// FIPS 202 domain separation suffix (`01`) + pad10*1 start bit (`1`) = `0b110`.
const SHA3_DOMAIN_SEP: u8 = 0x06;

/// Streaming FIPS 202 SHA3-256 hasher.
#[derive(Clone)]
pub struct Sha3_256 {
    sponge: Sponge<SHA3_256_RATE>,
}

impl Sha3_256 {
    /// Creates a new SHA3-256 streaming hasher.
    #[inline]
    pub const fn new() -> Self {
        Self { sponge: Sponge::new() }
    }

    /// Absorbs input bytes into the hash state.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Finalizes the digest and returns the 32-byte SHA3-256 hash.
    #[inline]
    pub fn finalize(mut self) -> [u8; 32] {
        self.sponge.finalize_pad(SHA3_DOMAIN_SEP);
        let mut out = [0u8; 32];
        self.sponge.squeeze(&mut out);
        out
    }
}

impl Default for Sha3_256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Streaming FIPS 202 SHA3-512 hasher.
#[derive(Clone)]
pub struct Sha3_512 {
    sponge: Sponge<SHA3_512_RATE>,
}

impl Sha3_512 {
    /// Creates a new SHA3-512 streaming hasher.
    #[inline]
    pub const fn new() -> Self {
        Self { sponge: Sponge::new() }
    }

    /// Absorbs input bytes into the hash state.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Finalizes the digest and returns the 64-byte SHA3-512 hash.
    #[inline]
    pub fn finalize(mut self) -> [u8; 64] {
        self.sponge.finalize_pad(SHA3_DOMAIN_SEP);
        let mut out = [0u8; 64];
        self.sponge.squeeze(&mut out);
        out
    }
}

impl Default for Sha3_512 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Computes the one-shot FIPS 202 SHA3-256 digest of `data`.
#[inline]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    #[cfg(target_arch = "x86_64")]
    if super::state_bmi::has_bmi1_bmi2() {
        return unsafe { super::state_bmi::oneshot_sponge_bmi::<SHA3_256_RATE, 32>(data, SHA3_DOMAIN_SEP) };
    }
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize()
}

/// Computes the one-shot FIPS 202 SHA3-512 digest of `data`.
#[inline]
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    #[cfg(target_arch = "x86_64")]
    if super::state_bmi::has_bmi1_bmi2() {
        return unsafe { super::state_bmi::oneshot_sponge_bmi::<SHA3_512_RATE, 64>(data, SHA3_DOMAIN_SEP) };
    }
    let mut h = Sha3_512::new();
    h.update(data);
    h.finalize()
}
