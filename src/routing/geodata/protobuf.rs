//! Zero-copy Protobuf message field iterator (`ProtoIter`).

use crate::lowlevel::bits::endian::{load_u32_le, load_u64_le};

pub use super::error::ProtoError;
use super::varint::{read_varint, WireType};

/// Zero-copy decoded value of a single Protobuf field.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ProtoVal<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed64(u64),
    Fixed32(u32),
}

impl<'a> ProtoVal<'a> {
    #[inline(always)]
    pub const fn as_varint(&self) -> Option<u64> {
        match *self { Self::Varint(v) => Some(v), _ => None }
    }

    #[inline(always)]
    pub const fn as_bytes(&self) -> Option<&'a [u8]> {
        match *self { Self::Bytes(b) => Some(b), _ => None }
    }

    #[inline]
    pub fn as_str(&self) -> Option<&'a str> {
        self.as_bytes().and_then(|b| core::str::from_utf8(b).ok())
    }
}

/// Zero-copy streaming iterator yielding `(field_num, ProtoVal<'a>)` from a byte slice.
#[derive(Copy, Clone, Debug)]
pub struct ProtoIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoIter<'a> {
    #[inline(always)]
    pub const fn new(buf: &'a [u8]) -> Self { Self { buf, pos: 0 } }

    #[inline(always)]
    pub fn remaining(&self) -> &'a [u8] { &self.buf[self.pos..] }

    /// Reads the next `(field_num, ProtoVal)` or `Ok(None)` at EOF.
    /// On error, advances cursor to EOF so subsequent calls terminate cleanly.
    #[inline]
    pub fn next_field(&mut self) -> Result<Option<(u32, ProtoVal<'a>)>, ProtoError> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let Some((tag, tn)) = read_varint(&self.buf[self.pos..]) else {
            return self.fail(ProtoError::InvalidVarint);
        };
        let raw_wt = (tag & 0x07) as u8;
        let Some(wt) = WireType::from_u8(raw_wt) else {
            return self.fail(ProtoError::UnsupportedWireType(raw_wt));
        };
        let fnum = tag >> 3;
        if fnum == 0 || fnum > (u32::MAX as u64) {
            return self.fail(ProtoError::InvalidTag);
        }
        self.pos += tn;
        Ok(Some((fnum as u32, self.read_value(wt)?)))
    }

    #[inline]
    fn read_value(&mut self, wt: WireType) -> Result<ProtoVal<'a>, ProtoError> {
        let rem = &self.buf[self.pos..];
        match wt {
            WireType::Varint => {
                let Some((v, n)) = read_varint(rem) else {
                    return self.fail(ProtoError::InvalidVarint);
                };
                self.pos += n;
                Ok(ProtoVal::Varint(v))
            }
            WireType::LengthDelimited => {
                let Some((len_u64, n)) = read_varint(rem) else {
                    return self.fail(ProtoError::InvalidVarint);
                };
                let Ok(len) = usize::try_from(len_u64) else {
                    return self.fail(ProtoError::LengthOverflow);
                };
                let start = self.pos + n;
                let Some(end) = start.checked_add(len).filter(|&e| e <= self.buf.len()) else {
                    return self.fail(ProtoError::Truncated);
                };
                self.pos = end;
                Ok(ProtoVal::Bytes(&self.buf[start..end]))
            }
            WireType::Fixed64 => {
                if rem.len() < 8 {
                    return self.fail(ProtoError::Truncated);
                }
                self.pos += 8;
                Ok(ProtoVal::Fixed64(load_u64_le(rem)))
            }
            WireType::Fixed32 => {
                if rem.len() < 4 {
                    return self.fail(ProtoError::Truncated);
                }
                self.pos += 4;
                Ok(ProtoVal::Fixed32(load_u32_le(rem)))
            }
        }
    }

    #[inline]
    fn fail<T>(&mut self, err: ProtoError) -> Result<T, ProtoError> {
        self.pos = self.buf.len();
        Err(err)
    }
}

impl<'a> Iterator for ProtoIter<'a> {
    type Item = Result<(u32, ProtoVal<'a>), ProtoError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self.next_field() {
            Ok(Some(pair)) => Some(Ok(pair)),
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        }
    }
}
