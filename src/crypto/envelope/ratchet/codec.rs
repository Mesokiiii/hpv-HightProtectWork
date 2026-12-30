//! Raw packet sealing, opening, anti-replay enforcement, and spoof-proof RX auto-ratchet.

use crate::crypto::envelope::cascade::dual_aead::{
    open_decoded, open_inner, open_outer_split, seal_into, CASCADE_OVERHEAD,
};
use crate::crypto::envelope::cascade::header::{WireHeader, FLAG_REKEY, WIRE_HEADER_LEN};
use crate::crypto::envelope::combiner::session_keys::{direction_key_context, DirectionalKeys};
use crate::crypto::envelope::ratchet::rekey::{
    peek_direction_arx, peek_direction_ratchet, PendingRxArx,
};
use crate::crypto::envelope::ratchet::state::RatchetChannel;
use crate::crypto::envelope::EnvelopeError;
use crate::lowlevel::memory::{SecretBuf, Zeroize};

/// Deferred state update produced by [`RatchetChannel::open_uncommitted`].
/// If dropped without calling [`RatchetChannel::commit_rx`], all tentative keys zeroize.
pub(crate) enum RxCommit {
    Current {
        seq: u64,
    },
    Rekey {
        seq: u64,
        next_chain: SecretBuf<32>,
        next_keys: DirectionalKeys,
    },
}

impl RatchetChannel {
    /// Seals raw `plaintext` with caller `flags` under the active TX epoch into `out`.
    pub fn seal(
        &mut self,
        plaintext: &[u8],
        flags: u8,
        out: &mut [u8],
    ) -> Result<usize, EnvelopeError> {
        let total = plaintext
            .len()
            .checked_add(CASCADE_OVERHEAD)
            .ok_or(EnvelopeError::PayloadTooLarge)?;
        if out.len() < total {
            return Err(EnvelopeError::BufferTooSmall);
        }
        let seq = self.tx_tracker.next_seq()?;
        let header = WireHeader::new(self.tx.epoch, seq, flags, 0);
        seal_into(&self.tx, &header, plaintext, out)
    }

    /// Opens and authenticates `frame` into `out` WITHOUT committing `rx_window` or
    /// tentative `FLAG_REKEY` epoch state until caller invokes [`Self::commit_rx`].
    ///
    /// For `FLAG_REKEY`, only the outer ARX credentials `(arx_key, nonce_salt)` are cached
    /// and checked first; `Aes256Gcm` expansion runs ONLY after outer Poly1305 passes.
    pub(crate) fn open_uncommitted(
        &mut self,
        frame: &[u8],
        out: &mut [u8],
    ) -> Result<(WireHeader, usize, RxCommit), EnvelopeError> {
        if frame.len() < CASCADE_OVERHEAD {
            return Err(EnvelopeError::BufferTooSmall);
        }
        let peek = WireHeader::decode(frame)?;
        if peek.epoch_low == self.rx.epoch as u32 {
            if !self.rx_window.check(peek.seq) {
                return Err(EnvelopeError::ReplayDetected);
            }
            let (hdr, n) = open_decoded(&self.rx, peek, frame, out)?;
            return Ok((hdr, n, RxCommit::Current { seq: peek.seq }));
        }

        let next_ep = self.rx.epoch.wrapping_add(1);
        if peek.has_flag(FLAG_REKEY) && peek.epoch_low == next_ep as u32 {
            let pt_len = frame.len() - CASCADE_OVERHEAD;
            if out.len() < pt_len {
                return Err(EnvelopeError::BufferTooSmall);
            }
            let ctx = direction_key_context(self.role, false);
            if self.next_rx_arx.as_ref().map_or(true, |c| c.epoch != next_ep) {
                let (arx_key, nonce_salt) = peek_direction_arx(&self.rx_chain, None, ctx, next_ep);
                self.next_rx_arx = Some(PendingRxArx::new(next_ep, arx_key, nonce_salt));
            }
            let cached = self.next_rx_arx.as_ref().unwrap();
            let (inner_tag, spn_nonce) = open_outer_split(
                cached.arx_key.as_bytes(),
                cached.nonce_salt.as_bytes(),
                next_ep,
                peek,
                frame,
                out,
            )?;
            let (next_chain, next_keys) =
                peek_direction_ratchet(&self.rx_chain, None, ctx, next_ep);
            let hdr_bytes: &[u8; WIRE_HEADER_LEN] = frame[..WIRE_HEADER_LEN].try_into().unwrap();
            open_inner(
                &next_keys.aes_gcm,
                hdr_bytes,
                next_ep,
                &spn_nonce,
                inner_tag.as_bytes(),
                &mut out[..pt_len],
            )?;
            return Ok((peek, pt_len, RxCommit::Rekey { seq: peek.seq, next_chain, next_keys }));
        }

        Err(EnvelopeError::EpochMismatch)
    }

    /// Commits a previously authenticated [`RxCommit`] into the channel state.
    #[inline]
    pub(crate) fn commit_rx(&mut self, commit: RxCommit) {
        match commit {
            RxCommit::Current { seq } => self.rx_window.commit(seq),
            RxCommit::Rekey { seq, next_chain, next_keys } => {
                self.rx.zeroize();
                self.rx_chain.zeroize();
                self.next_rx_arx = None;
                self.rx = next_keys;
                self.rx_chain = next_chain;
                self.rx_window.reset();
                self.rx_window.commit(seq);
            }
        }
    }

    /// Opens and authenticates a cascaded frame into `out`, enforcing O(1) anti-replay.
    pub fn open(
        &mut self,
        frame: &[u8],
        out: &mut [u8],
    ) -> Result<(WireHeader, usize), EnvelopeError> {
        let (hdr, n, commit) = self.open_uncommitted(frame, out)?;
        self.commit_rx(commit);
        Ok((hdr, n))
    }
}
