//! Portable constant-time bitsliced scalar AES-256-GCM fallback for CPUs without AES-NI/PCLMUL.

use super::ghash::Ghash;
use super::keysched::aes256_encrypt_block;
use crate::crypto::symmetric::AeadError;
use crate::lowlevel::arch::xor_in_place;
use crate::lowlevel::bits::endian::{load_u32_be, store_u32_be};
use crate::lowlevel::ct::compare::ct_eq_slice;
use crate::lowlevel::memory::zeroize::{zeroize_slice, Zeroize};

/// NIST SP 800-38D max plaintext length (`2^39 - 256` bits = `2^36 - 32` bytes).
pub(super) const MAX_GCM_PT_LEN: u64 = (1u64 << 36) - 32;
/// NIST SP 800-38D max AAD length (`2^64 - 1` bits = `2^61 - 1` whole bytes).
pub(super) const MAX_GCM_AAD_LEN: u64 = (1u64 << 61) - 1;

#[inline(always)]
pub(super) fn check_gcm_lens(aad_len: usize, pt_len: usize) {
    assert!((pt_len as u64) <= MAX_GCM_PT_LEN, "AES-256-GCM plaintext exceeds NIST SP 800-38D limit");
    assert!((aad_len as u64) <= MAX_GCM_AAD_LEN, "AES-256-GCM AAD exceeds NIST SP 800-38D limit");
}

#[inline(always)]
pub(super) fn make_j0(nonce: &[u8; 12]) -> [u8; 16] {
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    j0
}

#[inline(always)]
fn inc32(block: &mut [u8; 16]) {
    let ctr = load_u32_be(&block[12..16]).wrapping_add(1);
    store_u32_be(&mut block[12..16], ctr);
}

pub(super) fn rk_to_bytes(rk: &[[u32; 4]; 15]) -> [[u8; 16]; 15] {
    let mut out = [[0u8; 16]; 15];
    for r in 0..15 {
        for c in 0..4 {
            out[r][c * 4..c * 4 + 4].copy_from_slice(&rk[r][c].to_be_bytes());
        }
    }
    out
}

fn rk_from_bytes(rk: &[[u8; 16]; 15]) -> [[u32; 4]; 15] {
    let mut out = [[0u32; 4]; 15];
    for r in 0..15 {
        for c in 0..4 {
            out[r][c] = load_u32_be(&rk[r][c * 4..c * 4 + 4]);
        }
    }
    out
}

fn gctr(rk: &[[u32; 4]; 15], icb: [u8; 16], data: &mut [u8]) {
    let mut cb = icb;
    let mut offset = 0usize;
    let mut ks = [0u8; 16];
    while offset < data.len() {
        ks = aes256_encrypt_block(rk, &cb);
        inc32(&mut cb);
        let len = (data.len() - offset).min(16);
        xor_in_place(&mut data[offset..offset + len], &ks[..len]);
        offset += len;
    }
    ks.zeroize();
    cb.zeroize();
}

fn compute_tag(
    rk: &[[u32; 4]; 15],
    h: [u8; 16],
    j0: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; 16] {
    let mut ghash = Ghash::new(h);
    ghash.update_padded(aad);
    ghash.update_padded(ciphertext);

    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).wrapping_mul(8).to_be_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).wrapping_mul(8).to_be_bytes());
    ghash.update(&lens);

    let mut s = ghash.finalize();
    let mut e_j0 = aes256_encrypt_block(rk, j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ e_j0[i];
    }
    s.zeroize();
    e_j0.zeroize();
    tag
}

pub(super) fn scalar_seal(
    rk_bytes: &[[u8; 16]; 15],
    h: [u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    check_gcm_lens(aad.len(), buf.len());
    let mut rk = rk_from_bytes(rk_bytes);
    let mut j0 = make_j0(nonce);
    let mut ctr = j0;
    inc32(&mut ctr);
    gctr(&rk, ctr, buf);
    let tag = compute_tag(&rk, h, &j0, aad, buf);
    j0.zeroize();
    ctr.zeroize();
    rk.zeroize();
    tag
}

pub(super) fn scalar_open(
    rk_bytes: &[[u8; 16]; 15],
    h: [u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), AeadError> {
    check_gcm_lens(aad.len(), buf.len());
    let mut rk = rk_from_bytes(rk_bytes);
    let mut j0 = make_j0(nonce);
    let mut expected = compute_tag(&rk, h, &j0, aad, buf);
    let valid = ct_eq_slice(&expected, tag);
    expected.zeroize();
    if !valid {
        zeroize_slice(buf);
        j0.zeroize();
        rk.zeroize();
        return Err(AeadError::AuthFailed);
    }
    let mut ctr = j0;
    inc32(&mut ctr);
    gctr(&rk, ctr, buf);
    j0.zeroize();
    ctr.zeroize();
    rk.zeroize();
    Ok(())
}
