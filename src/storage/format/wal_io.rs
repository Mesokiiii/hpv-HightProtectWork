//! Bounded streaming WAL scan, durable append with rollback, and streaming compaction.

use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::lowlevel::bits::endian::{load_u32_le, load_u64_le};
use crate::storage::format::record::{
    decode_record, encode_parts_into, WalRecord, HEADER_LEN, MAX_PAYLOAD_LEN, TRAILER_LEN, WAL_MAGIC,
};
use crate::storage::format::wal_os::open_temp_new;
use crate::storage::StorageError;

pub(crate) use crate::storage::format::wal_os::{open_rw, sync_parent_dir};

const ZERO_PROBE_BUF: usize = 8 * 1024;
const STREAM_BUF_CAP: usize = 64 * 1024;

/// Streams `file` record-by-record from offset 0 without buffering the whole file in RAM.
pub(crate) fn scan_wal_file(file: &mut File) -> Result<(Vec<WalRecord>, u64, bool), StorageError> {
    let file_len = file.seek(SeekFrom::End(0))?;
    file.seek(SeekFrom::Start(0))?;
    let (mut records, mut header, mut frame) = (Vec::new(), [0u8; HEADER_LEN], Vec::new());
    let (mut off, mut torn) = (0u64, false);
    while off < file_len {
        let rem = file_len - off;
        if rem < HEADER_LEN as u64 { torn = true; break; }
        file.read_exact(&mut header)?;
        let magic = load_u32_le(&header);
        if magic == 0 && header.iter().all(|&b| b == 0) && is_all_zero_tail(file, rem - HEADER_LEN as u64)? {
            torn = true;
            break;
        }
        if magic != WAL_MAGIC { return Err(StorageError::BadMagic(magic)); }
        let seq = load_u64_le(&header[4..]);
        let payload_len = load_u32_le(&header[14..]) as usize;
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(StorageError::CorruptRecord { seq, reason: "payload exceeds MAX_PAYLOAD_LEN" });
        }
        let total_len = HEADER_LEN + payload_len + TRAILER_LEN;
        if rem < total_len as u64 { torn = true; break; }
        frame.clear();
        frame.extend_from_slice(&header);
        frame.resize(total_len, 0);
        file.read_exact(&mut frame[HEADER_LEN..])?;
        let (rec, consumed) = decode_record(&frame)?;
        debug_assert_eq!(consumed, total_len);
        records.push(rec);
        off += total_len as u64;
    }
    Ok((records, off, torn))
}

/// Runs `write_op` starting at `valid_len`; on any error truncates back and calls `sync_all`.
pub(crate) fn write_durable_or_rollback(
    file: &mut File,
    valid_len: u64,
    write_op: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), StorageError> {
    let res = file.seek(SeekFrom::Start(valid_len)).and_then(|_| write_op(file));
    if let Err(err) = res {
        let _ = file.set_len(valid_len).and_then(|()| file.sync_all());
        let _ = file.seek(SeekFrom::Start(valid_len));
        return Err(err.into());
    }
    Ok(())
}

/// Streams `live_records` into a unique temp file via a single reusable frame buffer.
pub(crate) fn write_compact_temp(
    target: &Path,
    live_records: &[(u16, Vec<u8>)],
) -> Result<(PathBuf, u64, u64, bool), StorageError> {
    let (tmp_path, tmp) = open_temp_new(target)?;
    match stream_records_to_file(tmp, live_records) {
        Ok((total, next_seq, exhausted)) => Ok((tmp_path, total, next_seq, exhausted)),
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

fn stream_records_to_file(
    tmp: File,
    live_records: &[(u16, Vec<u8>)],
) -> Result<(u64, u64, bool), StorageError> {
    let mut writer = BufWriter::with_capacity(STREAM_BUF_CAP, tmp);
    let (mut frame, mut total, mut seq, mut exhausted) = (Vec::new(), 0u64, 1u64, false);
    for (rec_kind, payload) in live_records {
        if exhausted { return Err(StorageError::InvalidFormat("WAL sequence number overflow")); }
        frame.clear();
        encode_parts_into(seq, *rec_kind, payload, &mut frame)?;
        writer.write_all(&frame)?;
        total = total.checked_add(frame.len() as u64)
            .ok_or(StorageError::InvalidFormat("WAL size overflow"))?;
        match seq.checked_add(1) {
            Some(next) => seq = next,
            None => exhausted = true,
        }
    }
    writer.flush()?;
    let file = writer.into_inner().map_err(|e| StorageError::from(e.into_error()))?;
    file.sync_all()?;
    Ok((total, seq, exhausted))
}

fn is_all_zero_tail(file: &mut File, mut rem: u64) -> Result<bool, StorageError> {
    let mut buf = [0u8; ZERO_PROBE_BUF];
    while rem > 0 {
        let want = (rem as usize).min(buf.len());
        file.read_exact(&mut buf[..want])?;
        if buf[..want].iter().any(|&b| b != 0) { return Ok(false); }
        rem -= want as u64;
    }
    Ok(true)
}
