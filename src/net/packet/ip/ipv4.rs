//! Zero-copy IPv4 packet view (`Ipv4Packet<'a>`).

use crate::lowlevel::bits::endian::load_u16_be;
use crate::net::packet::checksum::rfc1071::internet_checksum;
use crate::net::packet::PacketError;

pub use super::ipv4_mut::Ipv4PacketMut;

pub const IPV4_MIN_HEADER_LEN: usize = 20;

/// Validates IPv4 framing and returns declared `total_len` in bytes.
#[inline]
pub(super) fn validate_ipv4(buf: &[u8]) -> Result<usize, PacketError> {
    if buf.len() < IPV4_MIN_HEADER_LEN {
        return Err(PacketError::Truncated);
    }
    let version = buf[0] >> 4;
    if version != 4 {
        return Err(PacketError::InvalidVersion(version));
    }
    let ihl_bytes = ((buf[0] & 0x0F) as usize) * 4;
    if ihl_bytes < IPV4_MIN_HEADER_LEN {
        return Err(PacketError::InvalidHeaderLen(ihl_bytes));
    }
    let total_len = load_u16_be(&buf[2..]) as usize;
    if total_len < ihl_bytes || total_len > buf.len() {
        return Err(PacketError::InvalidLength {
            declared: total_len,
            available: buf.len(),
        });
    }
    Ok(total_len)
}

/// Zero-copy immutable view over a validated IPv4 packet slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Packet<'a>(&'a [u8]);

impl<'a> Ipv4Packet<'a> {
    /// Parses and validates an IPv4 packet without copying or allocating.
    #[inline]
    pub fn parse(buf: &'a [u8]) -> Result<Self, PacketError> {
        let total_len = validate_ipv4(buf)?;
        Ok(Self(&buf[..total_len]))
    }

    #[inline(always)]
    pub(super) const fn from_validated(buf: &'a [u8]) -> Self {
        Self(buf)
    }

    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] { self.0 }

    #[inline(always)]
    pub const fn version(&self) -> u8 { self.0[0] >> 4 }

    /// Internet Header Length in 32-bit words (`5..=15`).
    #[inline(always)]
    pub const fn ihl(&self) -> u8 { self.0[0] & 0x0F }

    /// Header length in bytes (`20..=60`).
    #[inline(always)]
    pub const fn ihl_bytes(&self) -> usize { (self.ihl() as usize) * 4 }

    /// 6-bit Differentiated Services Code Point (DSCP).
    #[inline(always)]
    pub const fn dscp(&self) -> u8 { self.0[1] >> 2 }

    #[inline(always)]
    pub const fn ecn(&self) -> u8 { self.0[1] & 0x03 }

    #[inline(always)]
    pub const fn total_len(&self) -> u16 { u16::from_be_bytes([self.0[2], self.0[3]]) }

    #[inline(always)]
    pub const fn identification(&self) -> u16 { u16::from_be_bytes([self.0[4], self.0[5]]) }

    #[inline(always)]
    pub const fn dont_fragment(&self) -> bool { (self.0[6] & 0x40) != 0 }

    #[inline(always)]
    pub const fn more_fragments(&self) -> bool { (self.0[6] & 0x20) != 0 }

    #[inline(always)]
    pub const fn frag_offset(&self) -> u16 { u16::from_be_bytes([self.0[6] & 0x1F, self.0[7]]) }

    #[inline(always)]
    pub const fn ttl(&self) -> u8 { self.0[8] }

    #[inline(always)]
    pub const fn protocol(&self) -> u8 { self.0[9] }

    #[inline(always)]
    pub const fn checksum(&self) -> u16 { u16::from_be_bytes([self.0[10], self.0[11]]) }

    #[inline(always)]
    pub const fn src_ip(&self) -> [u8; 4] { [self.0[12], self.0[13], self.0[14], self.0[15]] }

    #[inline(always)]
    pub const fn dst_ip(&self) -> [u8; 4] { [self.0[16], self.0[17], self.0[18], self.0[19]] }

    #[inline(always)]
    pub fn header(&self) -> &'a [u8] { &self.0[..self.ihl_bytes()] }

    #[inline(always)]
    pub fn payload(&self) -> &'a [u8] { &self.0[self.ihl_bytes()..] }

    /// Verifies the IPv4 header checksum using the 64-bit SWAR RFC 1071 engine.
    #[inline]
    pub fn verify_checksum(&self) -> bool {
        internet_checksum(self.header()) == 0
    }
}
