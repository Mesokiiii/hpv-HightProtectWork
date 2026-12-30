//! Zeroizing I/O scratch buffers and envelope error mapping for `PqTunnelStream`.

use crate::crypto::envelope::cascade::dual_aead::CASCADE_OVERHEAD;
use crate::crypto::envelope::padding::{BUCKETS, MAX_BUCKET_PAYLOAD};
use crate::crypto::envelope::EnvelopeError;
use crate::lowlevel::memory::zeroize_slice;
use crate::net::tunnel::TunnelError;

pub(super) const WIRE_LEN_PREFIX: usize = 2;
pub(super) const MIN_CIPHER_FRAME: usize = BUCKETS[0] + CASCADE_OVERHEAD;
pub(super) const MAX_CIPHER_FRAME: usize = BUCKETS[3] + CASCADE_OVERHEAD;

/// Reusable fixed-size and scratch buffers with automatic volatile zeroization on drop.
pub(super) struct TunnelScratch {
    pub tx_wire: [u8; WIRE_LEN_PREFIX + MAX_CIPHER_FRAME],
    pub rx_wire: [u8; MAX_CIPHER_FRAME],
    pub rx_plain: [u8; MAX_BUCKET_PAYLOAD],
    pub pad_entropy: [u8; 64],
    pub mux_buf: Vec<u8>,
}

impl TunnelScratch {
    pub fn new() -> Self {
        Self {
            tx_wire: [0u8; WIRE_LEN_PREFIX + MAX_CIPHER_FRAME],
            rx_wire: [0u8; MAX_CIPHER_FRAME],
            rx_plain: [0u8; MAX_BUCKET_PAYLOAD],
            pad_entropy: [0u8; 64],
            mux_buf: Vec::new(),
        }
    }
}

impl Drop for TunnelScratch {
    fn drop(&mut self) {
        zeroize_slice(&mut self.tx_wire);
        zeroize_slice(&mut self.rx_wire);
        zeroize_slice(&mut self.rx_plain);
        zeroize_slice(&mut self.pad_entropy);
        let cap = self.mux_buf.capacity();
        if cap > 0 {
            let ptr = self.mux_buf.as_mut_ptr();
            // SAFETY: Zeroes full allocated byte capacity (including spare) without aliasing `&mut [u8]`.
            for i in 0..cap {
                unsafe { core::ptr::write_volatile(ptr.add(i), 0u8) };
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Maps low-level cryptographic envelope errors into [`TunnelError`].
#[inline]
pub(super) fn map_envelope_err(err: EnvelopeError) -> TunnelError {
    match err {
        EnvelopeError::OuterAuthFailed => {
            TunnelError::Crypto("outer XChaCha20-Poly1305 auth failed")
        }
        EnvelopeError::InnerAuthFailed => TunnelError::Crypto("inner AES-256-GCM auth failed"),
        EnvelopeError::InvalidHeader => TunnelError::Crypto("invalid envelope wire header"),
        EnvelopeError::BufferTooSmall => TunnelError::Crypto("envelope buffer too small"),
        EnvelopeError::PayloadTooLarge => TunnelError::Crypto("envelope payload too large"),
        EnvelopeError::SequenceExhausted => TunnelError::Crypto("sequence counter exhausted"),
        EnvelopeError::EpochMismatch => TunnelError::Crypto("envelope epoch mismatch"),
        EnvelopeError::ReplayDetected => TunnelError::Crypto("replayed packet sequence detected"),
        EnvelopeError::InvalidPadding => TunnelError::Crypto("invalid constant-size padding"),
        EnvelopeError::CryptoFailure => TunnelError::Crypto("underlying AEAD failure"),
    }
}
