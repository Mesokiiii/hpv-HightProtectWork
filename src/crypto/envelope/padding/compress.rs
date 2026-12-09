//! CRIME/BREACH-safe optional lossless LZ4 payload compression + constant-size bucket padding.
//!
//! Inner wire format (inside the constant-size `256 / 512 / 1024 / 1408 B` bucket):
//! - `0x00 || raw_payload` (uncompressed; used when `allow_compress == false` or incompressible)
//! - `0x01 || orig_len: u16 LE || lz4_block` (ONLY when `allow_compress == true` AND strictly smaller)

use crate::crypto::envelope::padding::frame::{pad_payload, unpad_payload, MAX_BUCKET_PAYLOAD};
use crate::crypto::envelope::EnvelopeError;
use crate::lowlevel::compress::{compress_block, decompress_block, MIN_COMPRESS_LEN};
use crate::lowlevel::memory::zeroize_bytes;

/// Inner mode tag: raw uncompressed payload.
pub const MODE_RAW: u8 = 0x00;
/// Inner mode tag: LZ4 block preceded by `orig_len: u16 LE`.
pub const MODE_LZ4: u8 = 0x01;
/// Maximum raw payload bytes fitting inside the largest bucket after the 1-byte mode tag.
pub const MAX_RAW_BUCKET_PAYLOAD: usize = MAX_BUCKET_PAYLOAD - 1;

/// Optionally compresses `payload` (only when `allow_compress && strictly smaller`), prepends
/// the mode tag, and pads to a constant-size bucket (`256 / 512 / 1024 / 1408 B`).
pub fn compress_and_pad(
    payload: &[u8],
    allow_compress: bool,
    pad_entropy: &[u8],
    out: &mut [u8],
) -> Result<usize, EnvelopeError> {
    let plen = payload.len();
    let mut stage = [0u8; MAX_BUCKET_PAYLOAD];
    let mut framed_len = 0usize;

    if allow_compress && plen >= MIN_COMPRESS_LEN && plen <= u16::MAX as usize {
        let cap = (plen - 3).min(MAX_BUCKET_PAYLOAD - 3);
        if let Ok(comp_len) = compress_block(payload, &mut stage[3..3 + cap]) {
            stage[0] = MODE_LZ4;
            stage[1..3].copy_from_slice(&(plen as u16).to_le_bytes());
            framed_len = 3 + comp_len;
        }
    }
    if framed_len == 0 {
        if plen > MAX_RAW_BUCKET_PAYLOAD {
            zeroize_bytes(&mut stage);
            return Err(EnvelopeError::PayloadTooLarge);
        }
        stage[0] = MODE_RAW;
        stage[1..1 + plen].copy_from_slice(payload);
        framed_len = 1 + plen;
    }

    let res = pad_payload(&stage[..framed_len], pad_entropy, out);
    zeroize_bytes(&mut stage[..framed_len]);
    res
}

/// Validates constant-size bucket padding, decodes the mode tag, and optionally decompresses
/// while enforcing `orig_len <= max_out` before allocation (zip-bomb defense).
pub fn unpad_and_decompress(bucket: &[u8], max_out: usize) -> Result<Vec<u8>, EnvelopeError> {
    let mut stage = [0u8; MAX_BUCKET_PAYLOAD];
    let framed_len = unpad_payload(bucket, &mut stage)?;
    if framed_len == 0 { return Err(EnvelopeError::InvalidPadding); }

    let res = match stage[0] {
        MODE_RAW => {
            let raw = &stage[1..framed_len];
            if raw.len() > max_out { Err(EnvelopeError::PayloadTooLarge) } else { Ok(raw.to_vec()) }
        }
        MODE_LZ4 if framed_len >= 3 => {
            let orig_len = u16::from_le_bytes([stage[1], stage[2]]) as usize;
            if orig_len > max_out { Err(EnvelopeError::PayloadTooLarge) } else {
                let mut plain = vec![0u8; orig_len];
                match decompress_block(&stage[3..framed_len], &mut plain) {
                    Ok(n) if n == orig_len => Ok(plain),
                    _ => { zeroize_bytes(&mut plain); Err(EnvelopeError::InvalidPadding) }
                }
            }
        }
        _ => Err(EnvelopeError::InvalidPadding),
    };
    zeroize_bytes(&mut stage[..framed_len]);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::envelope::padding::BUCKETS;

    #[test]
    fn compress_shrinks_bucket_and_blocks_zip_bomb() {
        let json = br#"{"protocol":"vless","security":"reality","sni":"cloudflare.com","alpn":["h2"]}"#.repeat(14);
        let (mut b_cmp, mut b_raw) = ([0u8; 1408], [0u8; 1408]);
        let n_cmp = compress_and_pad(&json, true, &[0xA5; 16], &mut b_cmp).unwrap();
        let n_raw = compress_and_pad(&json, false, &[0xA5; 16], &mut b_raw).unwrap();
        assert!(BUCKETS.contains(&n_cmp) && n_cmp == 256 && n_raw == 1408);
        assert_eq!(unpad_and_decompress(&b_cmp[..n_cmp], 4096).unwrap(), json);
        assert_eq!(unpad_and_decompress(&b_raw[..n_raw], 4096).unwrap(), json);
        assert_eq!(unpad_and_decompress(&b_cmp[..n_cmp], 512), Err(EnvelopeError::PayloadTooLarge));
    }

    #[test]
    fn incompressible_never_expands_and_rejects_bad_mode() {
        let (mut rnd, mut s) = ([0u8; 200], 0x1234_5678_9ABC_DEF0u64);
        for b in &mut rnd { s = s.wrapping_mul(6364136223846793005).wrapping_add(1); *b = (s >> 56) as u8; }
        let mut bucket = [0u8; 1408];
        let n = compress_and_pad(&rnd, true, &[], &mut bucket).unwrap();
        assert_eq!((n, bucket[2]), (256, MODE_RAW));
        assert_eq!(unpad_and_decompress(&bucket[..n], 256).unwrap(), rnd);
        bucket[2] = 0xFE;
        assert_eq!(unpad_and_decompress(&bucket[..n], 256), Err(EnvelopeError::InvalidPadding));
    }
}
