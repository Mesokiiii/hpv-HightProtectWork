//! Little-endian binary encoding helpers for WAL store payloads.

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

/// Appends a length-prefixed (`u32`) byte slice.
#[inline]
pub fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

/// Appends a length-prefixed (`u32`) UTF-8 string.
#[inline]
pub fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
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
