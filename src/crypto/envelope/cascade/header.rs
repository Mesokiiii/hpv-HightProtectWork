//! Compact 16-byte bit-packed wire header with zero-copy encode/decode.
//!
//! Wire layout (little-endian, naturally aligned, 16 bytes total):
//! - Byte 0:     `version` (4 high bits) | `reserved` (4 low bits, must be 0)
//! - Byte 1:     `flags`   (8 bitflags: padded, rekey, keepalive, control, etc.)
//! - Bytes 2..4: `pad_len` (`u16` LE; set to 0 in privacy-padded bucket mode)
//! - Bytes 4..8: `epoch_low` (`u32` LE; lower 32 bits of monotonic ratchet epoch)
//! - Bytes 8..16:`seq` (`u64` LE; monotonic per-epoch packet sequence counter)

use crate::crypto::envelope::EnvelopeError;

/// Exact encoded byte size of [`WireHeader`].
pub const WIRE_HEADER_LEN: usize = 16;

/// Current wire protocol version (4-bit value in `1..=15`).
pub const WIRE_VERSION_V1: u8 = 1;

/// Flag bit: inner plaintext is constant-size bucket-padded.
pub const FLAG_PADDED: u8 = 1 << 0;
/// Flag bit: frame signals or carries an epoch rekey transition.
pub const FLAG_REKEY: u8 = 1 << 1;
/// Flag bit: keepalive / cover-traffic dummy packet.
pub const FLAG_KEEPALIVE: u8 = 1 << 2;
/// Flag bit: control-plane frame rather than data-plane payload.
pub const FLAG_CONTROL: u8 = 1 << 3;
/// Flag bit: upper transport fragment continuation (`0x10`, authenticated in AAD).
pub const FLAG_MORE_FRAGMENTS: u8 = 1 << 4;

/// Compact 16-byte wire header authenticated as AAD by both AEAD cascade layers.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireHeader {
    /// 4-bit protocol version (`WIRE_VERSION_V1 = 1`).
    pub version: u8,
    /// Bitmask of `FLAG_*` indicators.
    pub flags: u8,
    /// Optional header-level padding length metadata (`0` when hidden inside bucket).
    pub pad_len: u16,
    /// Lower 32 bits of the current ratchet epoch.
    pub epoch_low: u32,
    /// Monotonic 64-bit packet sequence number within the epoch.
    pub seq: u64,
}

impl WireHeader {
    /// Constructs a v1 wire header from an epoch, sequence, flags, and pad length.
    #[inline]
    pub const fn new(epoch: u64, seq: u64, flags: u8, pad_len: u16) -> Self {
        Self {
            version: WIRE_VERSION_V1,
            flags,
            pad_len,
            epoch_low: epoch as u32,
            seq,
        }
    }

    /// Encodes the header directly into a fixed 16-byte array (zero-copy, two 64-bit stores).
    #[inline(always)]
    pub fn encode(&self, out: &mut [u8; WIRE_HEADER_LEN]) {
        // Pack 4-bit version in upper nibble; lower nibble reserved = 0.
        let lo = (((self.version & 0x0F) << 4) as u64)
            | ((self.flags as u64) << 8)
            | ((self.pad_len as u64) << 16)
            | ((self.epoch_low as u64) << 32);
        out[0..8].copy_from_slice(&lo.to_le_bytes());
        out[8..16].copy_from_slice(&self.seq.to_le_bytes());
    }

    /// Encodes the header into the first 16 bytes of a mutable slice.
    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> Result<(), EnvelopeError> {
        if dst.len() < WIRE_HEADER_LEN {
            return Err(EnvelopeError::BufferTooSmall);
        }
        let arr: &mut [u8; WIRE_HEADER_LEN] = (&mut dst[..WIRE_HEADER_LEN])
            .try_into()
            .map_err(|_| EnvelopeError::BufferTooSmall)?;
        self.encode(arr);
        Ok(())
    }

    /// Returns the encoded 16-byte wire representation by value.
    #[inline]
    pub fn to_bytes(&self) -> [u8; WIRE_HEADER_LEN] {
        let mut buf = [0u8; WIRE_HEADER_LEN];
        self.encode(&mut buf);
        buf
    }

    /// Decodes a 16-byte wire header from the start of `src`, validating version and reserved bits.
    #[inline]
    pub fn decode(src: &[u8]) -> Result<Self, EnvelopeError> {
        if src.len() < WIRE_HEADER_LEN {
            return Err(EnvelopeError::InvalidHeader);
        }
        let ver_byte = src[0];
        let version = ver_byte >> 4;
        let reserved = ver_byte & 0x0F;
        if version != WIRE_VERSION_V1 || reserved != 0 {
            return Err(EnvelopeError::InvalidHeader);
        }
        let flags = src[1];
        let pad_len = u16::from_le_bytes([src[2], src[3]]);
        let epoch_low = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
        let seq = u64::from_le_bytes([
            src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
        ]);
        Ok(Self {
            version,
            flags,
            pad_len,
            epoch_low,
            seq,
        })
    }

    /// Returns true if the given flag bit(s) are set.
    #[inline]
    pub const fn has_flag(&self, flag: u8) -> bool {
        (self.flags & flag) == flag
    }
}
