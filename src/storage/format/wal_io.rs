//! Low-level WAL file I/O, torn-tail recovery scan, and atomic temp-file helpers.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::storage::format::record::{decode_record, encode_record_into, WalRecord};
use crate::storage::StorageError;

/// Opens or creates a WAL file with read/write access.
pub(crate) fn open_rw(path: &Path) -> Result<File, StorageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?)
}

/// Scans `file` from offset 0, returning `(records, valid_byte_len, had_torn_tail)`.
///
/// Partial trailing records (`TruncatedRecord`) and zero-filled crash tails are
/// ignored safely; mid-file corruption returns an error immediately.
pub(crate) fn scan_wal_file(file: &mut File) -> Result<(Vec<WalRecord>, u64, bool), StorageError> {
    file.seek(SeekFrom::Start(0))?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;

    let mut records = Vec::new();
    let mut off = 0usize;
    let mut torn = false;
    while off < raw.len() {
        match decode_record(&raw[off..]) {
            Ok((rec, consumed)) => {
                records.push(rec);
                off += consumed;
            }
            Err(StorageError::TruncatedRecord) => {
                torn = true;
                break;
            }
            Err(StorageError::BadMagic(0)) if raw[off..].iter().all(|&b| b == 0) => {
                torn = true;
                break;
            }
            Err(err) => return Err(err),
        }
    }
    Ok((records, off as u64, torn))
}

/// Encodes `live_records` into a sibling temp file and durably flushes via `sync_all`.
///
/// Returns `(tmp_path, total_bytes_written, next_seq)`.
pub(crate) fn write_compact_temp(
    target: &Path,
    live_records: &[(u16, Vec<u8>)],
) -> Result<(PathBuf, u64, u64), StorageError> {
    let tmp_path = sibling_temp_path(target);
    let mut buf = Vec::new();
    let mut seq = 1u64;
    for (kind, payload) in live_records {
        let rec = WalRecord {
            seq,
            kind: *kind,
            payload: payload.clone(),
        };
        encode_record_into(&rec, &mut buf)?;
        seq = seq.saturating_add(1);
    }

    let mut tmp = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp_path)?;
    tmp.write_all(&buf)?;
    tmp.sync_all()?;
    drop(tmp);

    Ok((tmp_path, buf.len() as u64, seq))
}

/// Builds a deterministic sibling `.compact.tmp` path next to `path`.
pub(crate) fn sibling_temp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".compact.tmp");
    PathBuf::from(name)
}
