//! Signed `.hpwtheme` binary bundle (`HPWT` v1) packer and verifier.
//! Wire: `b"HPWT" || 1u8 || ed25519_pk[32] || ed25519_sig[64] || body([flags: u8][lz4_or_raw])`.

use crate::crypto::hash::blake3::blake3_hash;
use crate::crypto::signatures::ed25519::{verify, Ed25519Public, Ed25519Secret, Ed25519Sig};
use crate::lowlevel::compress::{compress_if_beneficial, decompress_framed};
use crate::lowlevel::ct::ct_eq_32;

use super::asset_sandbox::validate_asset_bytes;
use super::builtins::is_builtin;
use super::css_sandbox::sanitize_theme_css;
use super::quota::{
    validate_asset_name, validate_theme_id, ThemeError, MAX_ASSETS_PER_THEME, MAX_THEME_TOTAL_BYTES,
};

const MAGIC: &[u8; 4] = b"HPWT";
const VERSION: u8 = 1;
const HDR_LEN: usize = 4 + 1 + 32 + 64;
const DOMAIN: &[u8] = b"NHPW-HPWT-V1";
const MAX_BUNDLE_BYTES: usize = MAX_THEME_TOTAL_BYTES + 4096;

/// Verified, sandbox-sanitized contents of a signed `.hpwtheme` bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeBundle {
    pub theme_id: String,
    pub css: String,
    pub assets: Vec<(String, Vec<u8>)>,
    pub provider_pk: [u8; 32],
}

/// Sanitizes CSS and assets, packs `HPWT` v1, and signs with Ed25519.
pub fn pack_signed_theme(
    theme_id: &str, raw_css: &str, assets: &[(String, Vec<u8>)], sk: &Ed25519Secret,
) -> Result<(Vec<u8>, [u8; 32]), ThemeError> {
    let theme_id = validate_theme_id(theme_id)?;
    if is_builtin(theme_id) { return Err(ThemeError::InvalidId("cannot pack built-in theme")); }
    if assets.len() > MAX_ASSETS_PER_THEME { return Err(ThemeError::QuotaExceeded("too many assets")); }
    let clean_css = sanitize_theme_css(theme_id, raw_css.as_bytes())?;
    let (mut total, mut seen) = (clean_css.len(), Vec::with_capacity(assets.len()));
    let mut raw = Vec::with_capacity(8 + theme_id.len() + clean_css.len() + assets.len() * 64);
    push_prefixed(&mut raw, theme_id.as_bytes(), true);
    push_prefixed(&mut raw, &clean_css, false);
    raw.extend_from_slice(&(assets.len() as u16).to_le_bytes());
    for (name, data) in assets {
        let (safe, kind) = validate_asset_name(name)?;
        if seen.contains(&safe) { return Err(ThemeError::InvalidAssetName("duplicate asset name")); }
        seen.push(safe);
        validate_asset_bytes(kind, data)?;
        total = total.checked_add(data.len()).ok_or(ThemeError::QuotaExceeded("bundle overflow"))?;
        if total > MAX_THEME_TOTAL_BYTES { return Err(ThemeError::QuotaExceeded("bundle exceeds 2 MiB")); }
        push_prefixed(&mut raw, safe.as_bytes(), true);
        push_prefixed(&mut raw, data, false);
    }
    let mut comp = vec![0u8; raw.len()];
    let (is_comp, comp_len) = compress_if_beneficial(&raw, &mut comp)
        .map_err(|_| ThemeError::UnsafeAsset("bundle compression failed".into()))?;
    let mut body = Vec::with_capacity(1 + comp_len);
    body.push(u8::from(is_comp));
    body.extend_from_slice(&comp[..comp_len]);
    let (sig, pk) = (sk.sign(&sign_input(&body)), sk.public_key());
    let mut out = Vec::with_capacity(HDR_LEN + body.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(pk.as_bytes());
    out.extend_from_slice(sig.as_bytes());
    out.extend_from_slice(&body);
    if out.len() > MAX_BUNDLE_BYTES { return Err(ThemeError::QuotaExceeded("bundle exceeds size cap")); }
    let digest = blake3_hash(&out);
    Ok((out, digest))
}

/// Verifies size limits, optional BLAKE3/Ed25519 pins, signature, and re-sanitizes CSS and assets.
pub fn unpack_and_verify_theme(
    bytes: &[u8], expected_blake3: Option<&[u8; 32]>, expected_pk: Option<&[u8; 32]>,
) -> Result<ThemeBundle, ThemeError> {
    if bytes.len() > MAX_BUNDLE_BYTES { return Err(ThemeError::QuotaExceeded("bundle exceeds size cap")); }
    if bytes.len() < HDR_LEN + 1 || &bytes[..4] != MAGIC || bytes[4] != VERSION {
        return Err(ThemeError::UnsafeAsset("invalid or truncated HPWT v1 header".into()));
    }
    if let Some(pin) = expected_blake3 {
        if !ct_eq_32(&blake3_hash(bytes), pin) { return Err(ThemeError::UnsafeAsset("bundle BLAKE3 pin mismatch".into())); }
    }
    let (mut pk, mut sig) = ([0u8; 32], [0u8; 64]);
    pk.copy_from_slice(&bytes[5..37]);
    sig.copy_from_slice(&bytes[37..HDR_LEN]);
    if let Some(want_pk) = expected_pk {
        if !ct_eq_32(&pk, want_pk) { return Err(ThemeError::UnsafeAsset("bundle provider key mismatch".into())); }
    }
    let body = &bytes[HDR_LEN..];
    if !verify(&Ed25519Public(pk), &sign_input(body), &Ed25519Sig(sig)) {
        return Err(ThemeError::UnsafeAsset("invalid Ed25519 bundle signature".into()));
    }
    if body[0] > 1 { return Err(ThemeError::UnsafeAsset("unsupported HPWT bundle flags".into())); }
    let raw = decompress_framed(body[0] == 1, &body[1..], MAX_BUNDLE_BYTES)
        .map_err(|_| ThemeError::UnsafeAsset("bundle decompression failed".into()))?;
    decode_and_resanitize(&raw, pk)
}

fn decode_and_resanitize(raw: &[u8], provider_pk: [u8; 32]) -> Result<ThemeBundle, ThemeError> {
    let mut cur = 0usize;
    let id_str = core::str::from_utf8(read_prefixed(raw, &mut cur, true)?).map_err(|_| ThemeError::InvalidId("non-utf8 id"))?;
    let theme_id = validate_theme_id(id_str)?.to_owned();
    if is_builtin(&theme_id) { return Err(ThemeError::InvalidId("cannot unpack over built-in theme")); }
    let clean_css = sanitize_theme_css(&theme_id, read_prefixed(raw, &mut cur, false)?)?;
    let css = String::from_utf8(clean_css).map_err(|_| ThemeError::UnsafeCss("non-utf8 css".into()))?;
    let count = u16::from_le_bytes(read_n(raw, &mut cur, 2)?.try_into().unwrap()) as usize;
    if count > MAX_ASSETS_PER_THEME { return Err(ThemeError::QuotaExceeded("too many assets")); }
    let (mut total, mut assets) = (css.len(), Vec::with_capacity(count));
    for _ in 0..count {
        let nstr = core::str::from_utf8(read_prefixed(raw, &mut cur, true)?).map_err(|_| ThemeError::InvalidAssetName("non-utf8 name"))?;
        let (safe, kind) = validate_asset_name(nstr)?;
        if assets.iter().any(|(n, _): &(String, Vec<u8>)| n == safe) { return Err(ThemeError::InvalidAssetName("duplicate asset name")); }
        let data = read_prefixed(raw, &mut cur, false)?;
        validate_asset_bytes(kind, data)?;
        total = total.checked_add(data.len()).ok_or(ThemeError::QuotaExceeded("bundle overflow"))?;
        if total > MAX_THEME_TOTAL_BYTES { return Err(ThemeError::QuotaExceeded("bundle exceeds 2 MiB")); }
        assets.push((safe.to_owned(), data.to_vec()));
    }
    if cur != raw.len() { return Err(ThemeError::UnsafeAsset("trailing bytes in bundle".into())); }
    Ok(ThemeBundle { theme_id, css, assets, provider_pk })
}

fn push_prefixed(dst: &mut Vec<u8>, data: &[u8], u16_len: bool) {
    if u16_len { dst.extend_from_slice(&(data.len() as u16).to_le_bytes()); }
    else { dst.extend_from_slice(&(data.len() as u32).to_le_bytes()); }
    dst.extend_from_slice(data);
}

fn sign_input(body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + body.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(body);
    m
}

fn read_n<'a>(buf: &'a [u8], cur: &mut usize, n: usize) -> Result<&'a [u8], ThemeError> {
    let end = cur.checked_add(n).ok_or(ThemeError::UnsafeAsset("cursor overflow".into()))?;
    if end > buf.len() { return Err(ThemeError::UnsafeAsset("truncated bundle body".into())); }
    let s = &buf[*cur..end];
    *cur = end;
    Ok(s)
}

fn read_prefixed<'a>(buf: &'a [u8], cur: &mut usize, u16_len: bool) -> Result<&'a [u8], ThemeError> {
    let n = if u16_len { u16::from_le_bytes(read_n(buf, cur, 2)?.try_into().unwrap()) as usize }
            else { u32::from_le_bytes(read_n(buf, cur, 4)?.try_into().unwrap()) as usize };
    read_n(buf, cur, n)
}
