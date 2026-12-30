//! Decryption half of cascaded dual-family AEAD (outer XChaCha20-Poly1305, then inner AES-256-GCM).

use crate::crypto::envelope::cascade::header::{WireHeader, WIRE_HEADER_LEN};
use crate::crypto::envelope::cascade::nonce::derive_both_nonces;
use crate::crypto::envelope::cascade::wipe::fast_zeroize;
use crate::crypto::envelope::combiner::session_keys::DirectionalKeys;
use crate::crypto::envelope::EnvelopeError;
use crate::crypto::symmetric::aes::Aes256Gcm;
use crate::crypto::symmetric::chacha::aead as chacha_aead;
use crate::lowlevel::memory::SecretBuf;

use super::dual_aead::{CASCADE_OVERHEAD, INNER_TAG_LEN, OUTER_TAG_LEN};

#[inline(always)]
pub(crate) fn build_inner_aad(hdr: &[u8; WIRE_HEADER_LEN], epoch: u64) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..16].copy_from_slice(hdr);
    aad[16..24].copy_from_slice(&epoch.to_le_bytes());
    aad
}

/// Verifies outer XChaCha20-Poly1305 directly over `frame` and splits decrypted bytes
/// into `out[..pt_len]` and the returned zeroize-on-drop `inner_tag` without expanding AES-256-GCM.
#[inline]
pub(crate) fn open_outer_split(
    arx_key: &[u8; 32],
    nonce_salt: &[u8; 12],
    epoch: u64,
    header: WireHeader,
    frame: &[u8],
    out: &mut [u8],
) -> Result<(SecretBuf<INNER_TAG_LEN>, [u8; 12]), EnvelopeError> {
    if frame.len() < CASCADE_OVERHEAD {
        return Err(EnvelopeError::BufferTooSmall);
    }
    if header.epoch_low != epoch as u32 {
        return Err(EnvelopeError::EpochMismatch);
    }
    let pt_len = frame.len() - CASCADE_OVERHEAD;
    if out.len() < pt_len {
        return Err(EnvelopeError::BufferTooSmall);
    }
    let (spn_nonce, arx_nonce) = derive_both_nonces(nonce_salt, epoch, header.seq)?;
    let hdr_bytes: &[u8; WIRE_HEADER_LEN] = frame[..WIRE_HEADER_LEN].try_into().unwrap();
    let outer_end = frame.len() - OUTER_TAG_LEN;
    let outer_ct = &frame[WIRE_HEADER_LEN..outer_end];
    let outer_tag: &[u8; OUTER_TAG_LEN] = frame[outer_end..].try_into().unwrap();

    let mut inner_tag = SecretBuf::<INNER_TAG_LEN>::zeroed();
    if chacha_aead::open_split(
        arx_key,
        &arx_nonce,
        hdr_bytes,
        outer_ct,
        outer_tag,
        &mut out[..pt_len],
        inner_tag.as_mut_bytes(),
    )
    .is_err()
    {
        return Err(EnvelopeError::OuterAuthFailed);
    }
    Ok((inner_tag, spn_nonce))
}

/// Verifies and decrypts inner AES-256-GCM in-place on `pt_mut`, zeroizing it on failure.
#[inline]
pub(crate) fn open_inner(
    aes_gcm: &Aes256Gcm,
    hdr_bytes: &[u8; WIRE_HEADER_LEN],
    epoch: u64,
    spn_nonce: &[u8; 12],
    inner_tag: &[u8; INNER_TAG_LEN],
    pt_mut: &mut [u8],
) -> Result<(), EnvelopeError> {
    let inner_aad = build_inner_aad(hdr_bytes, epoch);
    if aes_gcm.open_in_place(spn_nonce, &inner_aad, pt_mut, inner_tag).is_err() {
        fast_zeroize(pt_mut);
        return Err(EnvelopeError::InnerAuthFailed);
    }
    Ok(())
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
    let (inner_tag, spn_nonce) = open_outer_split(
        keys.arx_key.as_bytes(),
        keys.nonce_salt.as_bytes(),
        keys.epoch,
        header,
        frame,
        out,
    )?;
    let pt_len = frame.len() - CASCADE_OVERHEAD;
    let hdr_bytes: &[u8; WIRE_HEADER_LEN] = frame[..WIRE_HEADER_LEN].try_into().unwrap();
    open_inner(
        &keys.aes_gcm,
        hdr_bytes,
        keys.epoch,
        &spn_nonce,
        inner_tag.as_bytes(),
        &mut out[..pt_len],
    )?;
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
