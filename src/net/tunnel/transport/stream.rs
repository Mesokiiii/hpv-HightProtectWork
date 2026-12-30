//! Encrypted PQ tunnel transport wrapping any `Read + Write` stream with
//! constant-size padded Cascaded Dual-AEAD frames and automatic epoch ratcheting.

use std::io::{Read, Write};

use crate::crypto::envelope::cascade::header::{FLAG_MORE_FRAGMENTS, FLAG_REKEY};
use crate::crypto::envelope::padding::MAX_BUCKET_PAYLOAD;
use crate::crypto::envelope::ratchet::state::RatchetChannel;
use crate::crypto::envelope::EnvelopeError;
use crate::net::tunnel::handshake::shared::monotonic_secs;
use crate::net::tunnel::TunnelError;
use crate::os::win32::entropy::csprng::fill_random;

use super::scratch::{
    map_envelope_err, TunnelScratch, MAX_CIPHER_FRAME, MIN_CIPHER_FRAME, WIRE_LEN_PREFIX,
};

/// Maximum logical plaintext message size (`64 KiB + 7`-byte mux header).
pub const MAX_TUNNEL_MESSAGE_LEN: usize = (u16::MAX as usize) + 8;
/// Maximum fragments accepted per logical reassembled message (prevents empty-frag DoS).
pub const MAX_FRAGMENTS_PER_MSG: usize = 64;

/// Bidirectional post-quantum encrypted stream with fixed-bucket traffic padding
/// and automatic forward-secret epoch ratcheting.
pub struct PqTunnelStream<S: Read + Write> {
    pub(super) inner: S,
    pub(super) channel: RatchetChannel,
    pub(super) scratch: TunnelScratch,
    pub(super) tx_rekey_pending: bool,
}

impl<S: Read + Write> PqTunnelStream<S> {
    /// Wraps an established stream and paired [`RatchetChannel`].
    pub fn new(inner: S, channel: RatchetChannel) -> Self {
        Self { inner, channel, scratch: TunnelScratch::new(), tx_rekey_pending: false }
    }

    /// Encrypts and writes `plaintext` as constant-size padded Cascaded-AEAD frames.
    pub fn send_padded(&mut self, plaintext: &[u8]) -> Result<(), TunnelError> {
        if plaintext.len() > MAX_TUNNEL_MESSAGE_LEN {
            return Err(TunnelError::FrameTooLarge { len: plaintext.len(), max: MAX_TUNNEL_MESSAGE_LEN });
        }
        if plaintext.is_empty() {
            return self.send_padded_chunk(&[], 0);
        }
        let mut offset = 0usize;
        while offset < plaintext.len() {
            let end = (offset + MAX_BUCKET_PAYLOAD).min(plaintext.len());
            let flags = if end < plaintext.len() { FLAG_MORE_FRAGMENTS } else { 0 };
            self.send_padded_chunk(&plaintext[offset..end], flags)?;
            offset = end;
        }
        Ok(())
    }

    /// Reads, authenticates, unpads, and reassembles one logical encrypted message.
    pub fn recv_padded(&mut self) -> Result<Vec<u8>, TunnelError> {
        let mut message = Vec::new();
        let mut frags = 0usize;
        loop {
            let mut prefix = [0u8; WIRE_LEN_PREFIX];
            self.inner.read_exact(&mut prefix)?;
            let frame_len = u16::from_be_bytes(prefix) as usize;
            if frame_len < MIN_CIPHER_FRAME {
                return Err(TunnelError::InvalidLength { expected: MIN_CIPHER_FRAME, actual: frame_len });
            }
            if frame_len > MAX_CIPHER_FRAME {
                return Err(TunnelError::FrameTooLarge { len: frame_len, max: MAX_CIPHER_FRAME });
            }
            let frame = &mut self.scratch.rx_wire[..frame_len];
            self.inner.read_exact(frame)?;
            let (hdr, plain_len) = self
                .channel
                .open_padded(frame, &mut self.scratch.rx_plain)
                .map_err(map_envelope_err)?;
            let more = hdr.has_flag(FLAG_MORE_FRAGMENTS);
            if plain_len == 0 && more {
                return Err(TunnelError::InvalidLength { expected: 1, actual: 0 });
            }
            frags += 1;
            if frags > MAX_FRAGMENTS_PER_MSG {
                return Err(TunnelError::FrameTooLarge { len: frags, max: MAX_FRAGMENTS_PER_MSG });
            }
            if message.len() + plain_len > MAX_TUNNEL_MESSAGE_LEN {
                return Err(TunnelError::FrameTooLarge {
                    len: message.len() + plain_len,
                    max: MAX_TUNNEL_MESSAGE_LEN,
                });
            }
            message.extend_from_slice(&self.scratch.rx_plain[..plain_len]);
            if !more {
                return Ok(message);
            }
        }
    }

    fn send_padded_chunk(&mut self, chunk: &[u8], base_flags: u8) -> Result<(), TunnelError> {
        fill_random(&mut self.scratch.pad_entropy)
            .map_err(|_| TunnelError::Entropy("padding entropy"))?;
        let now = monotonic_secs();
        if self.channel.should_rekey(now) && !self.tx_rekey_pending {
            self.channel.rekey_tx(None, now);
            self.tx_rekey_pending = true;
        }
        let mut flags = base_flags;
        if self.tx_rekey_pending || (self.channel.tx_epoch() > 0 && self.channel.tx_packets() == 0) {
            flags |= FLAG_REKEY;
            self.tx_rekey_pending = true;
        }
        let out = &mut self.scratch.tx_wire[WIRE_LEN_PREFIX..];
        let sealed_len = match self.channel.seal_padded(chunk, flags, &self.scratch.pad_entropy, out) {
            Ok(n) => n,
            Err(EnvelopeError::SequenceExhausted) => {
                self.channel.rekey_tx(None, now);
                self.tx_rekey_pending = true;
                self.channel
                    .seal_padded(chunk, flags | FLAG_REKEY, &self.scratch.pad_entropy, out)
                    .map_err(map_envelope_err)?
            }
            Err(err) => return Err(map_envelope_err(err)),
        };
        let len_bytes = (sealed_len as u16).to_be_bytes();
        self.scratch.tx_wire[0] = len_bytes[0];
        self.scratch.tx_wire[1] = len_bytes[1];
        self.inner.write_all(&self.scratch.tx_wire[..WIRE_LEN_PREFIX + sealed_len])?;
        self.tx_rekey_pending = false;
        Ok(())
    }
}
