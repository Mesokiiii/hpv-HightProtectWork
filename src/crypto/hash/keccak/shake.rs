//! FIPS 202 SHAKE128 and SHAKE256 extendable-output functions (XOF).

use super::sponge::Sponge;

/// Sponge absorption rate in bytes for SHAKE128 (1600 - 256 = 1344 bits).
pub const SHAKE128_RATE: usize = 168;
/// Sponge absorption rate in bytes for SHAKE256 (1600 - 512 = 1088 bits).
pub const SHAKE256_RATE: usize = 136;
/// FIPS 202 SHAKE domain suffix (`1111`) + pad10*1 start bit (`1`) = `0x1F`.
const SHAKE_DOMAIN_SEP: u8 = 0x1F;

/// Streaming FIPS 202 SHAKE128 XOF.
#[derive(Clone)]
pub struct Shake128 {
    sponge: Sponge<SHAKE128_RATE>,
    finalized: bool,
}

impl Shake128 {
    /// Creates a new SHAKE128 XOF instance.
    #[inline]
    pub const fn new() -> Self {
        Self { sponge: Sponge::new(), finalized: false }
    }

    /// Absorbs input bytes prior to finalization.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        debug_assert!(!self.finalized, "Shake128::update called after finalize_xof");
        self.sponge.absorb(data);
    }

    /// Transitions the sponge from absorbing to squeezing (idempotent).
    #[inline]
    pub fn finalize_xof(&mut self) -> &mut Self {
        if !self.finalized {
            self.sponge.finalize_pad(SHAKE_DOMAIN_SEP);
            self.finalized = true;
        }
        self
    }

    /// Squeezes arbitrary output bytes from the XOF stream.
    #[inline]
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.finalized {
            self.finalize_xof();
        }
        self.sponge.squeeze(out);
    }
}

impl Default for Shake128 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Streaming FIPS 202 SHAKE256 XOF.
#[derive(Clone)]
pub struct Shake256 {
    sponge: Sponge<SHAKE256_RATE>,
    finalized: bool,
}

impl Shake256 {
    /// Creates a new SHAKE256 XOF instance.
    #[inline]
    pub const fn new() -> Self {
        Self { sponge: Sponge::new(), finalized: false }
    }

    /// Absorbs input bytes prior to finalization.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        debug_assert!(!self.finalized, "Shake256::update called after finalize_xof");
        self.sponge.absorb(data);
    }

    /// Transitions the sponge from absorbing to squeezing (idempotent).
    #[inline]
    pub fn finalize_xof(&mut self) -> &mut Self {
        if !self.finalized {
            self.sponge.finalize_pad(SHAKE_DOMAIN_SEP);
            self.finalized = true;
        }
        self
    }

    /// Squeezes arbitrary output bytes from the XOF stream.
    #[inline]
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.finalized {
            self.finalize_xof();
        }
        self.sponge.squeeze(out);
    }
}

impl Default for Shake256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot FIPS 202 SHAKE128 XOF filling `out`.
#[inline]
pub fn shake128(input: &[u8], out: &mut [u8]) {
    let mut xof = Shake128::new();
    xof.update(input);
    xof.finalize_xof().squeeze(out);
}

/// One-shot FIPS 202 SHAKE256 XOF filling `out`.
#[inline]
pub fn shake256(input: &[u8], out: &mut [u8]) {
    let mut xof = Shake256::new();
    xof.update(input);
    xof.finalize_xof().squeeze(out);
}
