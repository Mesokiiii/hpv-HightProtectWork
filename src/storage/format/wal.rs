//! Crash-safe append-only Write-Ahead Log (`WalFile`) with atomic compaction.

use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::storage::format::record::{encode_record_into, WalRecord};
use crate::storage::format::wal_io::{open_rw, scan_wal_file, write_compact_temp};
use crate::storage::StorageError;

/// Append-only CRC32C + BLAKE3-128 verified WAL file.
///
/// Replaces SQLite `DELETE`-mode stalls with single-write durable appends,
/// automatic torn-tail crash recovery, and atomic temp-file compaction.
pub struct WalFile {
    path: PathBuf,
    file: Option<File>,
    next_seq: u64,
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
        file.seek(SeekFrom::End(0))?;
        let next_seq = records.last().map_or(1, |r| r.seq.saturating_add(1));
        Ok(Self {
            path,
            file: Some(file),
            next_seq,
            valid_len: valid_end,
            record_count: records.len() as u64,
        })
    }

    /// Returns the filesystem path of this WAL file.
    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the next sequence number that will be assigned on [`Self::append`].
    #[inline]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns the count of valid records currently stored in the WAL.
    #[inline]
    pub const fn record_count(&self) -> u64 {
        self.record_count
    }

    /// Returns the verified byte length of the WAL on disk.
    #[inline]
    pub const fn byte_len(&self) -> u64 {
        self.valid_len
    }

    /// Appends one record, flushes via `sync_data`, and returns its sequence number.
    pub fn append(&mut self, kind: u16, payload: &[u8]) -> Result<u64, StorageError> {
        let seq = self.next_seq;
        let rec = WalRecord {
            seq,
            kind,
            payload: payload.to_vec(),
        };
        let mut frame = Vec::new();
        encode_record_into(&rec, &mut frame)?;

        let f = self.file_mut()?;
        f.seek(SeekFrom::End(0))?;
        f.write_all(&frame)?;
        f.sync_data()?;

        self.next_seq = seq.saturating_add(1);
        self.valid_len += frame.len() as u64;
        self.record_count += 1;
        Ok(seq)
    }

    /// Replays all intact records in order, ignoring any partial trailing record.
    pub fn replay(&mut self) -> Result<Vec<WalRecord>, StorageError> {
        let f = self.file_mut()?;
        let (records, _, _) = scan_wal_file(f)?;
        Ok(records)
    }

    /// Atomically compacts the WAL to only `live_records` via temp-file + `sync_all` + rename.
    ///
    /// Releases the open file handle before rename so replacement succeeds on Windows NTFS.
    pub fn compact(&mut self, live_records: &[(u16, Vec<u8>)]) -> Result<(), StorageError> {
        let (tmp_path, new_len, next_seq) = write_compact_temp(&self.path, live_records)?;
        self.file = None;
        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            self.file = open_rw(&self.path).ok();
            return Err(err.into());
        }
        let mut reopened = open_rw(&self.path)?;
        reopened.seek(SeekFrom::End(0))?;
        self.file = Some(reopened);
        self.valid_len = new_len;
        self.record_count = live_records.len() as u64;
        self.next_seq = next_seq;
        Ok(())
    }

    fn file_mut(&mut self) -> Result<&mut File, StorageError> {
        self.file
            .as_mut()
            .ok_or_else(|| StorageError::ProcessError("WAL file handle closed".into()))
    }
}
