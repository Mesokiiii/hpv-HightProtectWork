//! Fast Protobuf base-128 varint decoder/encoder and field tag splitter.

/// Supported Protobuf wire types (proto2/proto3 scalar, fixed, and length-delimited).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum WireType {
    Varint = 0,
    Fixed64 = 1,
    LengthDelimited = 2,
    Fixed32 = 5,
}

impl WireType {
    /// Converts a 3-bit Protobuf wire type tag to `WireType`.
    #[inline(always)]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Varint),
            1 => Some(Self::Fixed64),
            2 => Some(Self::LengthDelimited),
            5 => Some(Self::Fixed32),
            _ => None,
        }
    }
}

/// Decodes an unsigned 64-bit Protobuf base-128 varint from `buf`.
///
/// Unrolls the 1-byte and 2-byte fast paths (covering >98% of GeoIP/GeoSite tags,
/// lengths, and CIDR prefixes) and rejects truncated or >64-bit varints.
#[inline]
pub fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let &b0 = buf.first()?;
    if b0 < 0x80 {
        return Some((b0 as u64, 1));
    }
    let &b1 = buf.get(1)?;
    let mut val = (b0 & 0x7F) as u64;
    if b1 < 0x80 {
        return Some((val | ((b1 as u64) << 7), 2));
    }
    val |= ((b1 & 0x7F) as u64) << 7;
    let mut shift = 14u32;
    let mut i = 2usize;
    while i < 10 {
        let &b = buf.get(i)?;
        if i == 9 {
            if b > 1 {
                return None;
            }
            return Some((val | ((b as u64) << 63), 10));
        }
        val |= ((b & 0x7F) as u64) << shift;
        if b < 0x80 {
            return Some((val, i + 1));
        }
        shift += 7;
        i += 1;
    }
    None
}

/// Splits a decoded Protobuf field tag into `(field_number, wire_type)`.
///
/// Rejects invalid field number `0`, field numbers exceeding `u32::MAX`,
/// and deprecated/unknown wire types.
#[inline(always)]
pub const fn split_tag(tag: u64) -> Option<(u32, WireType)> {
    let field_num = tag >> 3;
    if field_num == 0 || field_num > (u32::MAX as u64) {
        return None;
    }
    match WireType::from_u8((tag & 0x07) as u8) {
        Some(wt) => Some((field_num as u32, wt)),
        None => None,
    }
}

/// Decodes a Protobuf field header `(field_number, wire_type, bytes_consumed)`.
#[inline]
pub fn read_tag(buf: &[u8]) -> Option<(u32, WireType, usize)> {
    let (tag, n) = read_varint(buf)?;
    let (field_num, wt) = split_tag(tag)?;
    Some((field_num, wt, n))
}

/// Encodes `val` as a Protobuf base-128 varint into a 10-byte stack buffer,
/// returning the number of bytes written (`1..=10`).
#[inline]
pub fn encode_varint(mut val: u64, out: &mut [u8; 10]) -> usize {
    let mut i = 0usize;
    while val >= 0x80 {
        out[i] = ((val as u8) & 0x7F) | 0x80;
        val >>= 7;
        i += 1;
    }
    out[i] = val as u8;
    i + 1
}
