//! Constant-size bucketed traffic padding to defeat AI traffic-analysis classifiers.
//!
//! Every padded plaintext is mapped to one of four fixed-size buckets:
//! `256`, `512`, `1024`, or `1408` bytes. The true payload length is encoded as a
//! 2-byte little-endian prefix inside the encrypted inner layer and validated in
//! constant time on unpad.

use crate::crypto::envelope::EnvelopeError;

/// Fixed packet payload buckets (in bytes) hiding application message boundaries.
pub const BUCKETS: [usize; 4] = [256, 512, 1024, 1408];

/// Size in bytes of the encrypted inner length prefix.
pub const PAD_LEN_HEADER: usize = 2;

/// Maximum raw payload bytes that fit inside the largest bucket (`1408 - 2`).
pub const MAX_BUCKET_PAYLOAD: usize = 1408 - PAD_LEN_HEADER;

/// Branchless constant-time `a <= b` predicate returning `1usize` if true, `0usize` if false.
#[inline]
const fn ct_le_usize(a: usize, b: usize) -> usize {
    // Uses subtraction underflow without branches (valid for all usize < isize::MAX).
    let diff = b.wrapping_sub(a);
    let neg_bit = diff >> (usize::BITS - 1);
    neg_bit ^ 1
}

/// Branchless constant-time `a == b` predicate returning `1usize` if equal, `0usize` otherwise.
#[inline]
const fn ct_eq_usize(a: usize, b: usize) -> usize {
    let x = a ^ b;
    let nz = (x | x.wrapping_neg()) >> (usize::BITS - 1);
    nz ^ 1
}

/// Selects the smallest fixed bucket (`256 / 512 / 1024 / 1408`) that holds `payload_len + 2`.
#[inline]
pub fn select_bucket(payload_len: usize) -> Result<usize, EnvelopeError> {
    if payload_len > MAX_BUCKET_PAYLOAD {
        return Err(EnvelopeError::PayloadTooLarge);
    }
    let needed = payload_len + PAD_LEN_HEADER;
    // Branchless selection across the 4 sorted buckets from largest down to smallest.
    let mut chosen = BUCKETS[3];
    let mut i = 2usize;
    loop {
        let b = BUCKETS[i];
        let fits_mask = ct_le_usize(needed, b).wrapping_neg();
        chosen = (b & fits_mask) | (chosen & !fits_mask);
        if i == 0 {
            break;
        }
        i -= 1;
    }
    Ok(chosen)
}

/// Pads `payload` into `out` up to the selected constant-size bucket.
///
/// Unused trailing bytes are filled using `pad_entropy` (cycled if shorter than needed;
/// zero-filled if empty — outer + inner AEAD still provide full IND-CPA indistinguishability).
/// Returns the exact bucket size written into `out`.
pub fn pad_payload(
    payload: &[u8],
    pad_entropy: &[u8],
    out: &mut [u8],
) -> Result<usize, EnvelopeError> {
    let bucket = select_bucket(payload.len())?;
    if out.len() < bucket {
        return Err(EnvelopeError::BufferTooSmall);
    }

    let len_bytes = (payload.len() as u16).to_le_bytes();
    out[0] = len_bytes[0];
    out[1] = len_bytes[1];

    let data_end = PAD_LEN_HEADER + payload.len();
    out[PAD_LEN_HEADER..data_end].copy_from_slice(payload);

    let tail = &mut out[data_end..bucket];
    if pad_entropy.is_empty() {
        tail.fill(0);
    } else {
        let elen = pad_entropy.len();
        for chunk in tail.chunks_mut(elen) {
            chunk.copy_from_slice(&pad_entropy[..chunk.len()]);
        }
    }

    Ok(bucket)
}

/// Validates bucket alignment and inner length prefix in constant time without leaking length,
/// then copies the unpadded payload into `out`.
pub fn unpad_payload(padded: &[u8], out: &mut [u8]) -> Result<usize, EnvelopeError> {
    let total = padded.len();
    let valid_bucket = ct_eq_usize(total, BUCKETS[0])
        | ct_eq_usize(total, BUCKETS[1])
        | ct_eq_usize(total, BUCKETS[2])
        | ct_eq_usize(total, BUCKETS[3]);
    if valid_bucket == 0 {
        return Err(EnvelopeError::InvalidPadding);
    }

    let real_len = u16::from_le_bytes([padded[0], padded[1]]) as usize;
    let max_in_bucket = total - PAD_LEN_HEADER;

    // Constant-time validation of payload length against bucket capacity and output buffer.
    let fits_bucket = ct_le_usize(real_len, max_in_bucket);
    let fits_out = ct_le_usize(real_len, out.len());

    if fits_bucket == 0 {
        return Err(EnvelopeError::InvalidPadding);
    }
    if fits_out == 0 {
        return Err(EnvelopeError::BufferTooSmall);
    }

    out[..real_len].copy_from_slice(&padded[PAD_LEN_HEADER..PAD_LEN_HEADER + real_len]);
    Ok(real_len)
}

/// Validates bucket alignment and inner length prefix in constant time, then shifts the
/// payload left in-place to `buf[..real_len]` with zero scratch buffer allocation.
pub(crate) fn unpad_in_place(buf: &mut [u8]) -> Result<usize, EnvelopeError> {
    let total = buf.len();
    let valid_bucket = ct_eq_usize(total, BUCKETS[0])
        | ct_eq_usize(total, BUCKETS[1])
        | ct_eq_usize(total, BUCKETS[2])
        | ct_eq_usize(total, BUCKETS[3]);
    if valid_bucket == 0 {
        return Err(EnvelopeError::InvalidPadding);
    }

    let real_len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    let max_in_bucket = total - PAD_LEN_HEADER;
    if ct_le_usize(real_len, max_in_bucket) == 0 {
        return Err(EnvelopeError::InvalidPadding);
    }

    buf.copy_within(PAD_LEN_HEADER..PAD_LEN_HEADER + real_len, 0);
    Ok(real_len)
}
