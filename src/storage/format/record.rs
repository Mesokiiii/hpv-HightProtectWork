//! Binary TLV WAL record framing with Castagnoli CRC32C, BLAKE3-128 MAC, and lossless LZ4.
//!
//! Wire layout (LE): `[magic:4][seq:8][kind:2][len:4][payload:len][crc32c:4][blake3_16:16]`
//! When `kind & KIND_FLAG_COMPRESSED != 0`, `payload` stores `[orig_len: u32 LE][lz4_block]`.

use crate::crypto::hash::blake3_hash;
use crate::lowlevel::bits::endian::{
    load_u16_le, load_u32_le, load_u64_le, store_u16_le, store_u32_le, store_u64_le,
};
use crate::lowlevel::compress::{compress_if_beneficial, decompress_framed};
use crate::lowlevel::ct::ct_eq_16;
use crate::storage::format::crc32c::crc32c;
use crate::storage::StorageError;

/// ASCII `"WAL1"` encoded as little-endian `u32`.
pub const WAL_MAGIC: u32 = u32::from_le_bytes(*b"WAL1");
/// Fixed header size: `magic(4) + seq(8) + kind(2) + len(4)`.
pub const HEADER_LEN: usize = 18;
/// Fixed trailer size: `crc32c(4) + blake3_16(16)`.
pub const TRAILER_LEN: usize = 20;
/// Maximum single WAL record payload size (16 MiB) to bound memory use.
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;
/// Bit 15 on wire `kind`: marks transparent lossless LZ4-compressed payloads.
pub const KIND_FLAG_COMPRESSED: u16 = 0x8000;
/// Minimum payload size (bytes) at which WAL attempts lossless compression.
pub const COMPRESS_THRESHOLD: usize = 96;

/// Standard record type tags stored in `WalRecord::kind`.
pub mod kind {
    pub const SETTINGS: u16 = 1;
    pub const PROFILE_PUT: u16 = 2;
    pub const PROFILE_DEL: u16 = 3;
    pub const SUBSCRIPTION_PUT: u16 = 4;
    pub const SUBSCRIPTION_DEL: u16 = 5;
    pub const ROUTE_PUT: u16 = 6;
    pub const ROUTE_DEL: u16 = 7;
    pub const ROUTE_CLEAR: u16 = 8;
    pub const CHECKPOINT: u16 = 9;
    pub const META_PUT: u16 = 10;
    pub const SETTINGS_V2: u16 = 11;
}

/// Decoded write-ahead log record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
    pub seq: u64,
    pub kind: u16,
    pub payload: Vec<u8>,
}

/// Encodes a [`WalRecord`] into a newly allocated verified wire frame.
pub fn encode_record(record: &WalRecord) -> Result<Vec<u8>, StorageError> {
    let mut out = Vec::with_capacity(checked_frame_len(record.payload.len())?);
    encode_parts_into(record.seq, record.kind, &record.payload, &mut out)?;
    Ok(out)
}

/// Appends a verified wire frame for `record` onto `out` without extra allocations.
pub fn encode_record_into(record: &WalRecord, out: &mut Vec<u8>) -> Result<(), StorageError> {
    encode_parts_into(record.seq, record.kind, &record.payload, out)
}

/// Appends a verified wire frame for raw `(seq, kind, payload)` without cloning `payload`.
pub(crate) fn encode_parts_into(
    seq: u64,
    rec_kind: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), StorageError> {
    let raw_len = payload.len();
    let total = checked_frame_len(raw_len)?;
    if (rec_kind & KIND_FLAG_COMPRESSED) != 0 { return Err(StorageError::InvalidFormat("record kind bit 15 is reserved")); }
    out.reserve(total);
    let (start, payload_off) = (out.len(), out.len() + HEADER_LEN);
    let mut wire_kind = rec_kind;
    let wire_len = if raw_len >= COMPRESS_THRESHOLD {
        out.resize(payload_off + raw_len, 0);
        let (compressed, n) = compress_if_beneficial(payload, &mut out[payload_off..payload_off + raw_len])
            .map_err(|_| StorageError::InvalidFormat("WAL payload compression failed"))?;
        if compressed { wire_kind |= KIND_FLAG_COMPRESSED; }
        out.truncate(payload_off + n);
        n
    } else {
        out.resize(payload_off, 0);
        out.extend_from_slice(payload);
        raw_len
    };
    store_u32_le(&mut out[start..], WAL_MAGIC);
    store_u64_le(&mut out[start + 4..], seq);
    store_u16_le(&mut out[start + 12..], wire_kind);
    store_u32_le(&mut out[start + 14..], wire_len as u32);
    let body = &out[start..];
    let (checksum, digest) = (crc32c(body), blake3_hash(body));
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&digest[..16]);
    Ok(())
}

/// Decodes and verifies a single [`WalRecord`] from the prefix of `buf`.
pub fn decode_record(buf: &[u8]) -> Result<(WalRecord, usize), StorageError> {
    if buf.len() < HEADER_LEN {
        return Err(StorageError::TruncatedRecord);
    }
    let magic = load_u32_le(buf);
    if magic != WAL_MAGIC {
        return Err(StorageError::BadMagic(magic));
    }
    let seq = load_u64_le(&buf[4..]);
    let raw_kind = load_u16_le(&buf[12..]);
    let payload_len = load_u32_le(&buf[14..]) as usize;
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(StorageError::CorruptRecord { seq, reason: "payload exceeds MAX_PAYLOAD_LEN" });
    }
    let body_end = HEADER_LEN + payload_len;
    let total_len = body_end + TRAILER_LEN;
    if buf.len() < total_len {
        return Err(StorageError::TruncatedRecord);
    }
    let body = &buf[..body_end];
    let expected_crc = load_u32_le(&buf[body_end..]);
    let actual_crc = crc32c(body);
    if expected_crc != actual_crc {
        return Err(StorageError::CrcMismatch { expected: expected_crc, actual: actual_crc });
    }
    let digest = blake3_hash(body);
    let (mut expected_tag, mut actual_tag) = ([0u8; 16], [0u8; 16]);
    expected_tag.copy_from_slice(&buf[body_end + 4..total_len]);
    actual_tag.copy_from_slice(&digest[..16]);
    if !ct_eq_16(&expected_tag, &actual_tag) {
        return Err(StorageError::HashMismatch { seq });
    }
    let is_comp = (raw_kind & KIND_FLAG_COMPRESSED) != 0;
    let payload = decompress_framed(is_comp, &buf[HEADER_LEN..body_end], MAX_PAYLOAD_LEN)
        .map_err(|_| StorageError::CorruptRecord { seq, reason: "invalid compressed payload" })?;
    Ok((WalRecord { seq, kind: raw_kind & !KIND_FLAG_COMPRESSED, payload }, total_len))
}

#[inline]
fn checked_frame_len(payload_len: usize) -> Result<usize, StorageError> {
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(StorageError::InvalidFormat("record payload exceeds 16 MiB"));
    }
    Ok(HEADER_LEN + payload_len + TRAILER_LEN)
}
