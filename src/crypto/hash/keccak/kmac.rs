//! NIST SP 800-185 KMAC256 message authentication code and PRF.
//!
//! Zero-allocation streaming implementation over `Sponge<136>` using
//! on-the-fly `bytepad` alignment and exact `left_encode` / `right_encode`.

use super::sponge::Sponge;

/// Sponge rate in bytes for cSHAKE256 / KMAC256 (1600 - 512 = 1088 bits).
pub const KMAC256_RATE: usize = 136;
/// NIST SP 800-185 cSHAKE domain separation suffix (`00`) + pad bit (`1`) = `0x04`.
const CSHAKE_DOMAIN_SEP: u8 = 0x04;
/// Function-name byte string `N = "KMAC"` per NIST SP 800-185 Section 4.3.
const KMAC_FUNC_NAME: &[u8] = b"KMAC";

/// Encodes `x` per NIST SP 800-185 `left_encode(x)` into a stack buffer.
#[inline]
pub fn left_encode(x: u64) -> ([u8; 9], usize) {
    let mut buf = [0u8; 9];
    if x == 0 {
        buf[0] = 1;
        return (buf, 2);
    }
    let be = x.to_be_bytes();
    let start = (x.leading_zeros() / 8) as usize;
    let n = 8 - start;
    buf[0] = n as u8;
    buf[1..=n].copy_from_slice(&be[start..8]);
    (buf, n + 1)
}

/// Encodes `x` per NIST SP 800-185 `right_encode(x)` into a stack buffer.
#[inline]
pub fn right_encode(x: u64) -> ([u8; 9], usize) {
    let mut buf = [0u8; 9];
    if x == 0 {
        buf[1] = 1;
        return (buf, 2);
    }
    let be = x.to_be_bytes();
    let start = (x.leading_zeros() / 8) as usize;
    let n = 8 - start;
    buf[..n].copy_from_slice(&be[start..8]);
    buf[n] = n as u8;
    (buf, n + 1)
}

#[inline]
fn absorb_encoded_string(sponge: &mut Sponge<KMAC256_RATE>, s: &[u8]) {
    let bit_len = (s.len() as u64)
        .checked_mul(8)
        .expect("encode_string bit length overflow");
    let (len_buf, len_n) = left_encode(bit_len);
    sponge.absorb(&len_buf[..len_n]);
    sponge.absorb(s);
}

/// Streaming NIST SP 800-185 KMAC256 authenticator / PRF.
#[derive(Clone)]
pub struct Kmac256 {
    sponge: Sponge<KMAC256_RATE>,
}

impl Kmac256 {
    /// Initializes a KMAC256 instance with secret `key` and domain `custom` string.
    pub fn new(key: &[u8], custom: &[u8]) -> Self {
        let mut sponge = Sponge::<KMAC256_RATE>::new();
        let (rate_buf, rate_len) = left_encode(KMAC256_RATE as u64);

        // cSHAKE256 prefix: bytepad(encode_string("KMAC") || encode_string(custom), 136).
        sponge.absorb(&rate_buf[..rate_len]);
        absorb_encoded_string(&mut sponge, KMAC_FUNC_NAME);
        absorb_encoded_string(&mut sponge, custom);
        sponge.pad_to_block();

        // KMAC key prefix: bytepad(encode_string(key), 136).
        sponge.absorb(&rate_buf[..rate_len]);
        absorb_encoded_string(&mut sponge, key);
        sponge.pad_to_block();

        Self { sponge }
    }

    /// Absorbs message bytes into the KMAC256 state.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Finalizes KMAC256 with fixed output length `out.len() * 8` bits.
    pub fn finalize(mut self, out: &mut [u8]) {
        let bit_len = (out.len() as u64)
            .checked_mul(8)
            .expect("KMAC256 output bit length overflow");
        let (r_buf, r_len) = right_encode(bit_len);
        self.sponge.absorb(&r_buf[..r_len]);
        self.sponge.finalize_pad(CSHAKE_DOMAIN_SEP);
        self.sponge.squeeze(out);
    }

    /// Finalizes and returns a 32-byte (256-bit) KMAC256 tag.
    #[inline]
    pub fn finalize_32(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.finalize(&mut out);
        out
    }

    /// Finalizes and returns a 64-byte (512-bit) KMAC256 tag.
    #[inline]
    pub fn finalize_64(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.finalize(&mut out);
        out
    }
}

/// Computes one-shot NIST SP 800-185 KMAC256 into `out`.
#[inline]
pub fn kmac256(key: &[u8], custom: &[u8], data: &[u8], out: &mut [u8]) {
    let mut mac = Kmac256::new(key, custom);
    mac.update(data);
    mac.finalize(out);
}

/// Computes a 32-byte NIST SP 800-185 KMAC256 tag.
#[inline]
pub fn kmac256_32(key: &[u8], custom: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Kmac256::new(key, custom);
    mac.update(data);
    mac.finalize_32()
}

/// Computes a 64-byte NIST SP 800-185 KMAC256 tag.
#[inline]
pub fn kmac256_64(key: &[u8], custom: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = Kmac256::new(key, custom);
    mac.update(data);
    mac.finalize_64()
}
