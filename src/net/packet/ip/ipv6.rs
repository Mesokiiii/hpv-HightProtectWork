//! Zero-copy IPv6 packet view (`Ipv6Packet<'a>`).

use crate::lowlevel::bits::endian::load_u16_be;
use crate::net::packet::PacketError;

pub use super::ipv6_mut::Ipv6PacketMut;

/// Fixed IPv6 base header length in bytes (RFC 8200).
pub const IPV6_HEADER_LEN: usize = 40;

#[inline]
pub(super) fn validate_ipv6(buf: &[u8]) -> Result<usize, PacketError> {
    if buf.len() < IPV6_HEADER_LEN {
        return Err(PacketError::Truncated);
    }
    let version = buf[0] >> 4;
    if version != 6 {
        return Err(PacketError::InvalidVersion(version));
    }
    let payload_len = load_u16_be(&buf[4..]) as usize;
    let total = IPV6_HEADER_LEN + payload_len;
    if total > buf.len() {
        return Err(PacketError::InvalidLength {
            declared: total,
            available: buf.len(),
        });
    }
    Ok(total)
}

/// Zero-copy immutable view over a validated IPv6 packet slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Packet<'a>(&'a [u8]);

impl<'a> Ipv6Packet<'a> {
    /// Parses and validates an IPv6 packet without copying or allocating.
    #[inline]
    pub fn parse(buf: &'a [u8]) -> Result<Self, PacketError> {
        let total = validate_ipv6(buf)?;
        Ok(Self(&buf[..total]))
    }

    #[inline(always)]
    pub(super) const fn from_validated(buf: &'a [u8]) -> Self {
        Self(buf)
    }

    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    #[inline(always)]
    pub const fn version(&self) -> u8 {
        self.0[0] >> 4
    }

    #[inline(always)]
    pub const fn traffic_class(&self) -> u8 {
        ((self.0[0] & 0x0F) << 4) | (self.0[1] >> 4)
    }

    #[inline(always)]
    pub const fn dscp(&self) -> u8 {
        self.traffic_class() >> 2
    }

    /// 20-bit IPv6 Flow Label.
    #[inline(always)]
    pub const fn flow_label(&self) -> u32 {
        (((self.0[1] & 0x0F) as u32) << 16) | ((self.0[2] as u32) << 8) | (self.0[3] as u32)
    }

    #[inline(always)]
    pub const fn payload_len(&self) -> u16 {
        u16::from_be_bytes([self.0[4], self.0[5]])
    }

    #[inline(always)]
    pub const fn next_header(&self) -> u8 {
        self.0[6]
    }

    #[inline(always)]
    pub const fn hop_limit(&self) -> u8 {
        self.0[7]
    }

    #[inline(always)]
    pub fn src_ip(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.0[8..24]);
        out
    }

    #[inline(always)]
    pub fn dst_ip(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&self.0[24..40]);
        out
    }

    #[inline(always)]
    pub fn header(&self) -> &'a [u8] {
        &self.0[..IPV6_HEADER_LEN]
    }

    #[inline(always)]
    pub fn payload(&self) -> &'a [u8] {
        &self.0[IPV6_HEADER_LEN..]
    }
}
