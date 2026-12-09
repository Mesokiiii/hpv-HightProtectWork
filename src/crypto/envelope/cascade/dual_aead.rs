//! Cascaded dual-family AEAD: inner AES-256-GCM (SPN) + outer XChaCha20-Poly1305 (ARX).
//!
//! Zero-copy, zero-allocation hot path:
//! - Reuses precomputed `keys.aes_gcm` (zero per-packet key schedule or GHASH `H` expansion).
//! - Seals directly in-place inside `out` with zero scratch buffer and zero extra copies.
//! - Opens via `chacha::aead::open_split` (verifying outer Poly1305 directly over `frame`
//!   before writing `out`), then verifies & decrypts inner AES-256-GCM in-place on `out`.

use crate::crypto::envelope::cascade::header::{WireHeader, WIRE_HEADER_LEN};
use crate::crypto::envelope::cascade::nonce::{check_seq_limit, derive_both_nonces};
use crate::crypto::envelope::cascade::wipe::fast_zeroize;
use crate::crypto::envelope::combiner::session_keys::DirectionalKeys;
use crate::crypto::envelope::EnvelopeError;
use crate::crypto::symmetric::chacha::aead as chacha_aead;

/// Authentication tag size of inner AES-256-GCM (128 bits).
pub const INNER_TAG_LEN: usize = 16;
/// Authentication tag size of outer XChaCha20-Poly1305 (128 bits).
pub const OUTER_TAG_LEN: usize = 16;
/// Total wire overhead: `16 B header + 16 B inner tag + 16 B outer tag = 48 B`.
pub const CASCADE_OVERHEAD: usize = WIRE_HEADER_LEN + INNER_TAG_LEN + OUTER_TAG_LEN;

#[inline(always)]
fn build_inner_aad(hdr: &[u8; WIRE_HEADER_LEN], epoch: u64) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..16].copy_from_slice(hdr);
    aad[16..24].copy_from_slice(&epoch.to_le_bytes());
    aad
}

/// Seals plaintext already staged in `out[WIRE_HEADER_LEN..WIRE_HEADER_LEN + pt_len]`
/// completely in-place with zero scratch buffers and zero redundant copies.
#[inline]
pub(crate) fn seal_in_place_framed(
    keys: &DirectionalKeys,
    header: &WireHeader,
    pt_len: usize,
    out: &mut [u8],
) -> Result<usize, EnvelopeError> {
    if header.epoch_low != keys.epoch as u32 {
        return Err(EnvelopeError::EpochMismatch);
    }
    let total = pt_len.checked_add(CASCADE_OVERHEAD).ok_or(EnvelopeError::PayloadTooLarge)?;
    if out.len() < total {
        return Err(EnvelopeError::BufferTooSmall);
    }
    let (spn_nonce, arx_nonce) = derive_both_nonces(keys.nonce_salt.as_bytes(), keys.epoch, header.seq)?;

    let (hdr_dst, rest) = out[..total].split_at_mut(WIRE_HEADER_LEN);
    let hdr_arr: &mut [u8; WIRE_HEADER_LEN] = hdr_dst.try_into().unwrap();
    header.encode(hdr_arr);
    let inner_aad = build_inner_aad(hdr_arr, keys.epoch);

    let (outer_region, outer_tag_dst) = rest.split_at_mut(pt_len + INNER_TAG_LEN);
    {
        let (pt_mut, inner_tag_dst) = outer_region.split_at_mut(pt_len);
        let inner_tag = keys.aes_gcm.seal_in_place(&spn_nonce, &inner_aad, pt_mut);
        inner_tag_dst.copy_from_slice(&inner_tag);
    }

    let outer_tag = chacha_aead::seal_in_place(keys.arx_key.as_bytes(), &arx_nonce, &hdr_arr[..], outer_region);
    outer_tag_dst.copy_from_slice(&outer_tag);
    Ok(total)
}

/// Seals `plaintext` into `out` as `[header(16) | outer_ct(pt+16) | outer_tag(16)]`.
/// Performs zero heap allocations, zero scratch buffers, and reuses precomputed `Aes256Gcm`.
pub fn seal_into(
    keys: &DirectionalKeys,
    header: &WireHeader,
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, EnvelopeError> {
    if header.epoch_low != keys.epoch as u32 {
        return Err(EnvelopeError::EpochMismatch);
    }
    let total = plaintext.len().checked_add(CASCADE_OVERHEAD).ok_or(EnvelopeError::PayloadTooLarge)?;
    if out.len() < total {
        return Err(EnvelopeError::BufferTooSmall);
    }
    check_seq_limit(header.seq)?;

    out[WIRE_HEADER_LEN..WIRE_HEADER_LEN + plaintext.len()].copy_from_slice(plaintext);
    seal_in_place_framed(keys, header, plaintext.len(), out)
}

/// Opens an already-decoded cascaded AEAD frame into `out` with zero scratch buffer
/// and zero heap allocation for arbitrary frame sizes.
#[inline]
pub(crate) fn open_decoded(
    keys: &DirectionalKeys,
    header: WireHeader,
    frame: &[u8],
    out: &mut [u8],
) -> Result<(WireHeader, usize), EnvelopeError> {
    if frame.len() < CASCADE_OVERHEAD {
        return Err(EnvelopeError::BufferTooSmall);
    }
    if header.epoch_low != keys.epoch as u32 {
        return Err(EnvelopeError::EpochMismatch);
    }
    let pt_len = frame.len() - CASCADE_OVERHEAD;
    if out.len() < pt_len {
        return Err(EnvelopeError::BufferTooSmall);
    }
    let (spn_nonce, arx_nonce) = derive_both_nonces(keys.nonce_salt.as_bytes(), keys.epoch, header.seq)?;

    let hdr_bytes: &[u8; WIRE_HEADER_LEN] = frame[..WIRE_HEADER_LEN].try_into().unwrap();
    let outer_end = frame.len() - OUTER_TAG_LEN;
    let outer_ct = &frame[WIRE_HEADER_LEN..outer_end];
    let outer_tag: &[u8; OUTER_TAG_LEN] = frame[outer_end..].try_into().unwrap();

    let mut inner_tag = [0u8; INNER_TAG_LEN];
    let outer_res = chacha_aead::open_split(
        keys.arx_key.as_bytes(), &arx_nonce, hdr_bytes, outer_ct, outer_tag,
        &mut out[..pt_len], &mut inner_tag,
    );
    if outer_res.is_err() {
        return Err(EnvelopeError::OuterAuthFailed);
    }

    let inner_aad = build_inner_aad(hdr_bytes, keys.epoch);
    if keys.aes_gcm.open_in_place(&spn_nonce, &inner_aad, &mut out[..pt_len], &inner_tag).is_err() {
        fast_zeroize(&mut inner_tag);
        fast_zeroize(&mut out[..pt_len]);
        return Err(EnvelopeError::InnerAuthFailed);
    }

    fast_zeroize(&mut inner_tag);
    Ok((header, pt_len))
}

/// Opens a cascaded AEAD frame into `out`, verifying outer tag first, then inner tag.
/// Zero heap allocation and zero scratch buffer copies for any frame size.
pub fn open_into(
    keys: &DirectionalKeys,
    frame: &[u8],
    out: &mut [u8],
) -> Result<(WireHeader, usize), EnvelopeError> {
    if frame.len() < CASCADE_OVERHEAD {
        return Err(EnvelopeError::BufferTooSmall);
    }
    let header = WireHeader::decode(&frame[..WIRE_HEADER_LEN])?;
    open_decoded(keys, header, frame, out)
}
