//! WAL `SUB_SCHEMA_V5` partner metadata tail encoder and decoder.

use crate::protocol::SubscriptionMeta;
use crate::storage::format::codec::{put_u16, put_u32, put_u64, try_put_opt_str, try_put_str};
use crate::storage::format::reader::{Reader, MAX_FIELD_LEN};
use crate::storage::StorageError;

const MAX_V5_MIRRORS: usize = 4;

/// Appends the `SUB_SCHEMA_V5` partner metadata tail onto `out`.
pub(super) fn encode_v5_tail(out: &mut Vec<u8>, m: &SubscriptionMeta) -> Result<(), StorageError> {
    if m.mirrors.len() > MAX_V5_MIRRORS {
        return Err(StorageError::InvalidFormat("too many subscription mirrors"));
    }
    put_u64(out, m.policy_flags);
    put_opt_bytes32(out, m.provider_pubkey.as_ref());
    put_u32(out, m.mirrors.len() as u32);
    for mirror in &m.mirrors {
        try_put_str(out, mirror, MAX_FIELD_LEN)?;
    }
    put_opt_bytes32(out, m.theme_blake3.as_ref());
    put_opt_bytes32(out, m.routing_blake3.as_ref());
    try_put_opt_str(out, m.manifest_url.as_deref(), MAX_FIELD_LEN)?;
    put_u64(out, m.link_expires_at);
    put_opt_u16(out, m.hwid_active);
    put_opt_u16(out, m.hwid_limit);
    try_put_opt_str(out, m.hwid_reset_url.as_deref(), MAX_FIELD_LEN)?;
    try_put_opt_str(out, m.stable_sub_id.as_deref(), MAX_FIELD_LEN)?;
    Ok(())
}

/// Decodes the `SUB_SCHEMA_V5` partner metadata tail from `src[*pos..]` into `m`.
pub(super) fn decode_v5_tail(
    src: &[u8],
    pos: &mut usize,
    m: &mut SubscriptionMeta,
) -> Result<(), StorageError> {
    let tail = src
        .get(*pos..)
        .ok_or(StorageError::InvalidFormat("v5 cursor out of bounds"))?;
    let mut r = Reader::new(tail);
    m.policy_flags = r.get_u64()?;
    m.provider_pubkey = get_opt_bytes32(&mut r)?;
    let mirror_cnt = r.get_u32()? as usize;
    if mirror_cnt > MAX_V5_MIRRORS {
        return Err(StorageError::InvalidFormat("too many subscription mirrors"));
    }
    let mut mirrors = Vec::with_capacity(mirror_cnt);
    for _ in 0..mirror_cnt {
        mirrors.push(r.get_str()?);
    }
    m.mirrors = mirrors;
    m.theme_blake3 = get_opt_bytes32(&mut r)?;
    m.routing_blake3 = get_opt_bytes32(&mut r)?;
    m.manifest_url = r.get_opt_str()?;
    m.link_expires_at = r.get_u64()?;
    m.hwid_active = get_opt_u16(&mut r)?;
    m.hwid_limit = get_opt_u16(&mut r)?;
    m.hwid_reset_url = r.get_opt_str()?;
    m.stable_sub_id = r.get_opt_str()?;
    *pos += tail.len() - r.remaining();
    Ok(())
}

#[inline]
fn put_opt_bytes32(out: &mut Vec<u8>, v: Option<&[u8; 32]>) {
    match v {
        Some(bytes) => {
            out.push(1);
            out.extend_from_slice(bytes);
        }
        None => out.push(0),
    }
}

#[inline]
fn get_opt_bytes32(r: &mut Reader<'_>) -> Result<Option<[u8; 32]>, StorageError> {
    match r.get_u8()? {
        0 => Ok(None),
        1 => {
            let mut out = [0u8; 32];
            out.copy_from_slice(r.take(32)?);
            Ok(Some(out))
        }
        _ => Err(StorageError::InvalidFormat("invalid option tag")),
    }
}

#[inline]
fn put_opt_u16(out: &mut Vec<u8>, v: Option<u16>) {
    match v {
        Some(n) => {
            out.push(1);
            put_u16(out, n);
        }
        None => out.push(0),
    }
}

#[inline]
fn get_opt_u16(r: &mut Reader<'_>) -> Result<Option<u16>, StorageError> {
    match r.get_u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.get_u16()?)),
        _ => Err(StorageError::InvalidFormat("invalid option tag")),
    }
}
