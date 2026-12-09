//! Encrypted PQ tunnel transport wrapping any `Read + Write` stream with
//! constant-size padded Cascaded Dual-AEAD frames and automatic epoch ratcheting.

use std::io::{Read, Write};

use crate::crypto::envelope::cascade::header::{FLAG_MORE_FRAGMENTS, FLAG_REKEY};
use crate::crypto::envelope::padding::MAX_BUCKET_PAYLOAD;
use crate::crypto::envelope::ratchet::state::RatchetChannel;
use crate::crypto::envelope::EnvelopeError;
use crate::os::win32::entropy::csprng::fill_random;

use crate::net::tunnel::handshake::shared::monotonic_secs;
use crate::net::tunnel::TunnelError;

use super::scratch::{
    map_envelope_err, TunnelScratch, MAX_CIPHER_FRAME, MIN_CIPHER_FRAME, WIRE_LEN_PREFIX,
};

/// Maximum logical plaintext message size (`64 KiB + 7`-byte mux header).
pub const MAX_TUNNEL_MESSAGE_LEN: usize = (u16::MAX as usize) + 8;

/// Bidirectional post-quantum encrypted stream with fixed-bucket traffic padding
/// and automatic forward-secret epoch ratcheting.
pub struct PqTunnelStream<S: Read + Write> {
    pub(super) inner: S,
    pub(super) channel: RatchetChannel,
    pub(super) scratch: TunnelScratch,
}

impl<S: Read + Write> PqTunnelStream<S> {
    /// Wraps an established stream and paired [`RatchetChannel`].
    pub fn new(inner: S, channel: RatchetChannel) -> Self {
        Self {
            inner,
            channel,
            scratch: TunnelScratch::new(),
        }
    }

    /// Encrypts and writes `plaintext` as constant-size padded Cascaded-AEAD frames.
    ///
    /// Automatically ratchets the TX epoch when packet/time limits expire, and
    /// transparently fragments payloads exceeding `MAX_BUCKET_PAYLOAD` (`1406` B).
    pub fn send_padded(&mut self, plaintext: &[u8]) -> Result<(), TunnelError> {
        if plaintext.len() > MAX_TUNNEL_MESSAGE_LEN {
            return Err(TunnelError::FrameTooLarge {
                len: plaintext.len(),
                max: MAX_TUNNEL_MESSAGE_LEN,
            });
        }
        if plaintext.is_empty() {
            return self.send_padded_chunk(&[], 0);
        }

        let mut offset = 0usize;
        while offset < plaintext.len() {
            let end = (offset + MAX_BUCKET_PAYLOAD).min(plaintext.len());
            let flags = if end < plaintext.len() {
                FLAG_MORE_FRAGMENTS
            } else {
                0
            };
            self.send_padded_chunk(&plaintext[offset..end], flags)?;
            offset = end;
        }
        Ok(())
    }

    /// Reads, authenticates, unpads, and reassembles one logical encrypted message.
    pub fn recv_padded(&mut self) -> Result<Vec<u8>, TunnelError> {
        let mut message = Vec::new();
        loop {
            let mut prefix = [0u8; WIRE_LEN_PREFIX];
            self.inner.read_exact(&mut prefix)?;
            let frame_len = u16::from_be_bytes(prefix) as usize;
            if !(MIN_CIPHER_FRAME..=MAX_CIPHER_FRAME).contains(&frame_len) {
                return Err(TunnelError::FrameTooLarge {
                    len: frame_len,
                    max: MAX_CIPHER_FRAME,
                });
            }

            let frame = &mut self.scratch.rx_wire[..frame_len];
            self.inner.read_exact(frame)?;

            let (hdr, plain_len) = self
                .channel
                .open_padded(frame, &mut self.scratch.rx_plain)
                .map_err(map_envelope_err)?;

            if message.len() + plain_len > MAX_TUNNEL_MESSAGE_LEN {
                return Err(TunnelError::FrameTooLarge {
                    len: message.len() + plain_len,
                    max: MAX_TUNNEL_MESSAGE_LEN,
                });
            }
            message.extend_from_slice(&self.scratch.rx_plain[..plain_len]);

            if !hdr.has_flag(FLAG_MORE_FRAGMENTS) {
                return Ok(message);
            }
        }
    }

    fn send_padded_chunk(&mut self, chunk: &[u8], base_flags: u8) -> Result<(), TunnelError> {
        fill_random(&mut self.scratch.pad_entropy)
            .map_err(|_| TunnelError::Entropy("padding entropy"))?;

        let now = monotonic_secs();
        if self.channel.should_rekey(now) {
            self.channel.rekey_tx(None, now);
        }

        let mut flags = base_flags;
        if self.channel.tx_epoch() > 0 && self.channel.tx_packets() == 0 {
            flags |= FLAG_REKEY;
        }

        let out = &mut self.scratch.tx_wire[WIRE_LEN_PREFIX..];
        let sealed_len = match self
            .channel
            .seal_padded(chunk, flags, &self.scratch.pad_entropy, out)
        {
            Ok(n) => n,
            Err(EnvelopeError::SequenceExhausted) => {
                self.channel.rekey_tx(None, now);
                self.channel
                    .seal_padded(chunk, flags | FLAG_REKEY, &self.scratch.pad_entropy, out)
                    .map_err(map_envelope_err)?
            }
            Err(err) => return Err(map_envelope_err(err)),
        };

        let len_bytes = (sealed_len as u16).to_be_bytes();
        self.scratch.tx_wire[0] = len_bytes[0];
        self.scratch.tx_wire[1] = len_bytes[1];
        self.inner
            .write_all(&self.scratch.tx_wire[..WIRE_LEN_PREFIX + sealed_len])?;
        Ok(())
    }
}
