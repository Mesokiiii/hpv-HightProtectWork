//! Bounds-checked sequential little-endian binary reader for WAL payloads.

use crate::storage::StorageError;

/// Maximum length of a single string or byte slice inside a store payload.
pub const MAX_FIELD_LEN: usize = 1024 * 1024;

/// Sequential bounds-checked reader over a little-endian binary slice.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Wraps a byte slice starting at offset 0.
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns the number of unread bytes remaining.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Reads exactly `n` bytes or returns [`StorageError::InvalidFormat`].
    #[inline]
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], StorageError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(StorageError::InvalidFormat("cursor overflow"))?;
        if end > self.buf.len() {
            return Err(StorageError::InvalidFormat("unexpected EOF in payload"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Reads one `u8`.
    #[inline]
    pub fn get_u8(&mut self) -> Result<u8, StorageError> {
        Ok(self.take(1)?[0])
    }

    /// Reads one `bool` (`0` or `1`).
    #[inline]
    pub fn get_bool(&mut self) -> Result<bool, StorageError> {
        match self.get_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(StorageError::InvalidFormat("invalid boolean tag")),
        }
    }

    /// Reads a little-endian `u16`.
    #[inline]
    pub fn get_u16(&mut self) -> Result<u16, StorageError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    /// Reads a little-endian `u32`.
    #[inline]
    pub fn get_u32(&mut self) -> Result<u32, StorageError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a little-endian `u64`.
    #[inline]
    pub fn get_u64(&mut self) -> Result<u64, StorageError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Reads a length-prefixed byte vector.
    pub fn get_bytes(&mut self) -> Result<Vec<u8>, StorageError> {
        let len = self.get_u32()? as usize;
        if len > MAX_FIELD_LEN {
            return Err(StorageError::InvalidFormat("field length exceeds limit"));
        }
        Ok(self.take(len)?.to_vec())
    }

    /// Reads a length-prefixed UTF-8 `String`.
    pub fn get_str(&mut self) -> Result<String, StorageError> {
        let raw = self.get_bytes()?;
        String::from_utf8(raw).map_err(|_| StorageError::InvalidFormat("invalid UTF-8 string"))
    }

    /// Reads an `Option<String>`.
    pub fn get_opt_str(&mut self) -> Result<Option<String>, StorageError> {
        match self.get_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.get_str()?)),
            _ => Err(StorageError::InvalidFormat("invalid option tag")),
        }
    }

    /// Reads an `Option<u32>`.
    pub fn get_opt_u32(&mut self) -> Result<Option<u32>, StorageError> {
        match self.get_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.get_u32()?)),
            _ => Err(StorageError::InvalidFormat("invalid option tag")),
        }
    }
}
