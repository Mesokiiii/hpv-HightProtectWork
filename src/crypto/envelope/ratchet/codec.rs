//! Raw packet sealing, opening, anti-replay enforcement, and spoof-proof RX auto-ratchet.

use crate::crypto::envelope::cascade::dual_aead::{open_decoded, seal_into, CASCADE_OVERHEAD};
use crate::crypto::envelope::cascade::header::{WireHeader, FLAG_REKEY};
use crate::crypto::envelope::combiner::session_keys::direction_key_context;
use crate::crypto::envelope::ratchet::rekey::peek_direction_ratchet;
use crate::crypto::envelope::ratchet::state::RatchetChannel;
use crate::crypto::envelope::EnvelopeError;
use crate::lowlevel::memory::Zeroize;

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

    /// Opens and authenticates a cascaded frame into `out`, enforcing O(1) anti-replay.
    ///
    /// Supports spoof-proof automatic RX ratcheting: if `FLAG_REKEY` is set and
    /// `epoch_low == rx.epoch + 1`, next-epoch keys are tried tentatively and ONLY
    /// committed after BOTH outer and inner AEAD tags verify.
    pub fn open(
        &mut self,
        frame: &[u8],
        out: &mut [u8],
    ) -> Result<(WireHeader, usize), EnvelopeError> {
        if frame.len() < CASCADE_OVERHEAD {
            return Err(EnvelopeError::BufferTooSmall);
        }
        let peek = WireHeader::decode(frame)?;
        if peek.epoch_low == self.rx.epoch as u32 {
            if !self.rx_window.check(peek.seq) {
                return Err(EnvelopeError::ReplayDetected);
            }
            let res = open_decoded(&self.rx, peek, frame, out)?;
            self.rx_window.commit(peek.seq);
            return Ok(res);
        }

        let next_ep = self.rx.epoch.wrapping_add(1);
        if peek.has_flag(FLAG_REKEY) && peek.epoch_low == next_ep as u32 {
            let ctx = direction_key_context(self.role, false);
            let (next_chain, next_keys) =
                peek_direction_ratchet(&self.rx_chain, None, ctx, next_ep);
            let res = open_decoded(&next_keys, peek, frame, out)?;
            self.rx.zeroize();
            self.rx_chain.zeroize();
            self.rx = next_keys;
            self.rx_chain = next_chain;
            self.rx_window.reset();
            self.rx_window.commit(peek.seq);
            return Ok(res);
        }

        Err(EnvelopeError::EpochMismatch)
    }
}
