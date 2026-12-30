//! Crash-safe append-only Write-Ahead Log (`WalFile`) with atomic compaction.

use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::storage::format::record::{encode_parts_into, WalRecord};
use crate::storage::format::wal_io::{
    open_rw, scan_wal_file, sync_parent_dir, write_compact_temp, write_durable_or_rollback,
};
use crate::storage::StorageError;

/// Append-only CRC32C + BLAKE3-128 verified WAL file.
pub struct WalFile {
    path: PathBuf,
    file: Option<File>,
    next_seq: u64,
    seq_exhausted: bool,
    valid_len: u64,
    record_count: u64,
}

impl WalFile {
    /// Opens or creates a WAL file, truncating any partial trailing record safely.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        let mut file = open_rw(&path)?;
        let (records, valid_end, had_torn_tail) = scan_wal_file(&mut file)?;
        if had_torn_tail {
            file.set_len(valid_end)?;
            file.sync_data()?;
        }
        file.seek(SeekFrom::Start(valid_end))?;
        let (next_seq, seq_exhausted) = match records.last().and_then(|r| r.seq.checked_add(1)) {
            Some(n) => (n, false),
            None if records.is_empty() => (1, false),
            None => (u64::MAX, true),
        };
        Ok(Self { path, file: Some(file), next_seq, seq_exhausted, valid_len: valid_end, record_count: records.len() as u64 })
    }

    #[inline]
    pub fn path(&self) -> &Path { &self.path }
    #[inline]
    pub const fn next_seq(&self) -> u64 { self.next_seq }
    #[inline]
    pub const fn record_count(&self) -> u64 { self.record_count }
    #[inline]
    pub const fn byte_len(&self) -> u64 { self.valid_len }

    /// Appends one record, flushes via `sync_data`, and rolls back on write/sync failure.
    pub fn append(&mut self, kind: u16, payload: &[u8]) -> Result<u64, StorageError> {
        if self.seq_exhausted {
            return Err(StorageError::InvalidFormat("WAL sequence number overflow"));
        }
        let seq = self.next_seq;
        let mut frame = Vec::new();
        encode_parts_into(seq, kind, payload, &mut frame)?;
        let new_len = self.valid_len.checked_add(frame.len() as u64)
            .ok_or(StorageError::InvalidFormat("WAL size overflow"))?;
        let new_count = self.record_count.checked_add(1)
            .ok_or(StorageError::InvalidFormat("WAL record count overflow"))?;
        let valid_len = self.valid_len;
        let f = self.file_mut()?;
        write_durable_or_rollback(f, valid_len, |file| {
            file.write_all(&frame)?;
            file.sync_data()
        })?;
        match seq.checked_add(1) {
            Some(next) => self.next_seq = next,
            None => self.seq_exhausted = true,
        }
        self.valid_len = new_len;
        self.record_count = new_count;
        Ok(seq)
    }

    /// Replays all intact records in order, ignoring any partial trailing record.
    pub fn replay(&mut self) -> Result<Vec<WalRecord>, StorageError> {
        let (records, _, _) = scan_wal_file(self.file_mut()?)?;
        Ok(records)
    }

    /// Atomically compacts the WAL to `live_records` via unique temp + `sync_all` + rename.
    pub fn compact(&mut self, live_records: &[(u16, Vec<u8>)]) -> Result<(), StorageError> {
        let (tmp_path, new_len, next_seq, seq_exhausted) = write_compact_temp(&self.path, live_records)?;
        self.file = None;
        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return match open_rw(&self.path) {
                Ok(mut f) => {
                    let _ = f.seek(SeekFrom::Start(self.valid_len));
                    self.file = Some(f);
                    Err(err.into())
                }
                Err(reopen_err) => Err(StorageError::Io(
                    err.kind(),
                    format!("WAL rename failed ({err}) and reopen failed ({reopen_err})"),
                )),
            };
        }
        let sync_res = sync_parent_dir(&self.path);
        let mut reopened = open_rw(&self.path)?;
        reopened.seek(SeekFrom::Start(new_len))?;
        self.file = Some(reopened);
        self.valid_len = new_len;
        self.record_count = live_records.len() as u64;
        self.next_seq = next_seq;
        self.seq_exhausted = seq_exhausted;
        sync_res
    }

    #[cfg(test)]
    pub(crate) fn force_seq_exhausted_for_test(&mut self) { self.seq_exhausted = true; }

    #[cfg(test)]
    pub(crate) fn fail_partial_append_for_test(&mut self, partial: &[u8]) -> Result<(), StorageError> {
        let valid_len = self.valid_len;
        write_durable_or_rollback(self.file_mut()?, valid_len, |file| {
            file.write_all(partial)?;
            Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "injected append failure"))
        })
    }

    fn file_mut(&mut self) -> Result<&mut File, StorageError> {
        self.file.as_mut().ok_or_else(|| StorageError::ProcessError("WAL file handle closed".into()))
    }
}
