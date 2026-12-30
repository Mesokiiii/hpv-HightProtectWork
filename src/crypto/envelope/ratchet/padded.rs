//! Zero-copy constant-size bucket-padded sealing and opening on [`RatchetChannel`].

use crate::crypto::envelope::cascade::dual_aead::{seal_in_place_framed, CASCADE_OVERHEAD};
use crate::crypto::envelope::cascade::header::{WireHeader, FLAG_PADDED, WIRE_HEADER_LEN};
use crate::crypto::envelope::cascade::wipe::fast_zeroize;
use crate::crypto::envelope::padding::frame::{
    pad_payload, select_bucket, unpad_in_place, unpad_payload, BUCKETS,
};
use crate::crypto::envelope::ratchet::state::RatchetChannel;
use crate::crypto::envelope::EnvelopeError;

const MAX_BUCKET_LEN: usize = BUCKETS[3];

impl RatchetChannel {
    /// Pads `plaintext` directly into `out`'s payload slot up to a constant-size bucket
    /// (`256/512/1024/1408` B), sets `FLAG_PADDED`, and seals in-place (zero stack scratch,
    /// zero double-copy, zero unused tail zero-init).
    pub fn seal_padded(
        &mut self,
        plaintext: &[u8],
        flags: u8,
        pad_entropy: &[u8],
        out: &mut [u8],
    ) -> Result<usize, EnvelopeError> {
        let bucket_len = select_bucket(plaintext.len())?;
        let total = bucket_len + CASCADE_OVERHEAD;
        if out.len() < total {
            return Err(EnvelopeError::BufferTooSmall);
        }
        let seq = self.tx_tracker.next_seq()?;
        let header = WireHeader::new(self.tx.epoch, seq, flags | FLAG_PADDED, 0);
        let _ = pad_payload(
            plaintext,
            pad_entropy,
            &mut out[WIRE_HEADER_LEN..WIRE_HEADER_LEN + bucket_len],
        )?;
        seal_in_place_framed(&self.tx, &header, bucket_len, out)
    }

    /// Opens a padded cascaded frame and unpads the inner bucket in constant time into `out`.
    ///
    /// Decrypts and unpads directly in-place inside `out` when `out.len() >= padded_len`,
    /// otherwise uses a right-sized bucket buffer so unused tail bytes are never zero-init'd.
    pub fn open_padded(
        &mut self,
        frame: &[u8],
        out: &mut [u8],
    ) -> Result<(WireHeader, usize), EnvelopeError> {
        if frame.len() < CASCADE_OVERHEAD {
            return Err(EnvelopeError::BufferTooSmall);
        }
        let pt_len = frame.len() - CASCADE_OVERHEAD;
        if pt_len > MAX_BUCKET_LEN {
            return Err(EnvelopeError::BufferTooSmall);
        }

        if out.len() >= pt_len {
            let (hdr, padded_len, commit) = self.open_uncommitted(frame, &mut out[..pt_len])?;
            if !hdr.has_flag(FLAG_PADDED) {
                fast_zeroize(&mut out[..padded_len]);
                return Err(EnvelopeError::InvalidPadding);
            }
            return match unpad_in_place(&mut out[..padded_len]) {
                Ok(n) => {
                    fast_zeroize(&mut out[n..padded_len]);
                    self.commit_rx(commit);
                    Ok((hdr, n))
                }
                Err(e) => {
                    fast_zeroize(&mut out[..padded_len]);
                    Err(e)
                }
            };
        }

        match pt_len {
            0..=256 => self.open_padded_buf::<256>(frame, pt_len, out),
            257..=512 => self.open_padded_buf::<512>(frame, pt_len, out),
            513..=1024 => self.open_padded_buf::<1024>(frame, pt_len, out),
            _ => self.open_padded_buf::<MAX_BUCKET_LEN>(frame, pt_len, out),
        }
    }

    #[inline(never)]
    fn open_padded_buf<const N: usize>(
        &mut self,
        frame: &[u8],
        pt_len: usize,
        out: &mut [u8],
    ) -> Result<(WireHeader, usize), EnvelopeError> {
        let mut buf = [0u8; N];
        let bucket = &mut buf[..pt_len];
        let (hdr, padded_len, commit) = self.open_uncommitted(frame, bucket)?;
        if !hdr.has_flag(FLAG_PADDED) {
            fast_zeroize(&mut bucket[..padded_len]);
            return Err(EnvelopeError::InvalidPadding);
        }
        let res = unpad_payload(&bucket[..padded_len], out);
        fast_zeroize(&mut bucket[..padded_len]);
        match res {
            Ok(n) => {
                self.commit_rx(commit);
                Ok((hdr, n))
            }
            Err(e) => Err(e),
        }
    }
}
