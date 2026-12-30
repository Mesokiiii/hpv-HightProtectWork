//! Little-endian binary encoding helpers for WAL store payloads.

use crate::storage::StorageError;

/// Appends a `bool` as `0u8` or `1u8`.
#[inline]
pub fn put_bool(out: &mut Vec<u8>, val: bool) {
    out.push(u8::from(val));
}

/// Appends a `u16` in little-endian order.
#[inline]
pub fn put_u16(out: &mut Vec<u8>, val: u16) {
    out.extend_from_slice(&val.to_le_bytes());
}

/// Appends a `u32` in little-endian order.
#[inline]
pub fn put_u32(out: &mut Vec<u8>, val: u32) {
    out.extend_from_slice(&val.to_le_bytes());
}

/// Appends a `u64` in little-endian order.
#[inline]
pub fn put_u64(out: &mut Vec<u8>, val: u64) {
    out.extend_from_slice(&val.to_le_bytes());
}

/// Appends a length-prefixed (`u32`) byte slice, panicking if length exceeds `u32::MAX`.
#[inline]
pub fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("WAL byte slice length exceeds u32::MAX");
    put_u32(out, len);
    out.extend_from_slice(bytes);
}

/// Appends a length-prefixed (`u32`) byte slice after enforcing `bytes.len() <= max_len`.
#[inline]
pub fn try_put_bytes(out: &mut Vec<u8>, bytes: &[u8], max_len: usize) -> Result<(), StorageError> {
    if bytes.len() > max_len {
        return Err(StorageError::InvalidFormat("field length exceeds limit"));
    }
    let len = u32::try_from(bytes.len())
        .map_err(|_| StorageError::InvalidFormat("field length exceeds u32"))?;
    put_u32(out, len);
    out.extend_from_slice(bytes);
    Ok(())
}

/// Appends a length-prefixed (`u32`) UTF-8 string.
#[inline]
pub fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
}

/// Appends a length-prefixed (`u32`) UTF-8 string after enforcing `s.len() <= max_len`.
#[inline]
pub fn try_put_str(out: &mut Vec<u8>, s: &str, max_len: usize) -> Result<(), StorageError> {
    try_put_bytes(out, s.as_bytes(), max_len)
}

/// Appends an `Option<&str>` (`0` for `None`, `1` + string for `Some`).
#[inline]
pub fn put_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            out.push(1);
            put_str(out, v);
        }
        None => out.push(0),
    }
}

/// Appends an `Option<&str>` after enforcing `v.len() <= max_len`.
#[inline]
pub fn try_put_opt_str(
    out: &mut Vec<u8>,
    s: Option<&str>,
    max_len: usize,
) -> Result<(), StorageError> {
    match s {
        Some(v) => {
            if v.len() > max_len {
                return Err(StorageError::InvalidFormat("field length exceeds limit"));
            }
            out.push(1);
            try_put_str(out, v, max_len)
        }
        None => {
            out.push(0);
            Ok(())
        }
    }
}

/// Appends an `Option<u32>` (`0` for `None`, `1` + LE `u32` for `Some`).
#[inline]
pub fn put_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
    match v {
        Some(n) => {
            out.push(1);
            put_u32(out, n);
        }
        None => out.push(0),
    }
}
