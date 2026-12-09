//! Zero-copy UDP datagram view (`UdpDatagram<'a>`).

use crate::net::packet::checksum::rfc1071::{
    finish_checksum, ipv4_pseudo_checksum, ipv6_pseudo_checksum,
};
use crate::net::packet::checksum::swar_sum::checksum_accumulate_u64;
use crate::net::packet::PacketError;

pub use super::udp_mut::UdpDatagramMut;

/// Fixed UDP header length in bytes (RFC 768).
pub const UDP_HEADER_LEN: usize = 8;

/// Validates UDP framing and returns the declared datagram length in bytes.
#[inline]
pub(super) fn validate_udp(buf: &[u8]) -> Result<usize, PacketError> {
    if buf.len() < UDP_HEADER_LEN {
        return Err(PacketError::Truncated);
    }
    let declared = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    if declared < UDP_HEADER_LEN || declared > buf.len() {
        return Err(PacketError::InvalidLength {
            declared,
            available: buf.len(),
        });
    }
    Ok(declared)
}

/// Zero-copy immutable view over a validated UDP datagram slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDatagram<'a>(&'a [u8]);

impl<'a> UdpDatagram<'a> {
    /// Parses and validates a UDP datagram without copying or allocating.
    /// Trims any trailing bytes beyond the declared UDP length.
    #[inline]
    pub fn parse(buf: &'a [u8]) -> Result<Self, PacketError> {
        let declared = validate_udp(buf)?;
        Ok(Self(&buf[..declared]))
    }

    #[inline(always)]
    pub(super) const fn from_validated(buf: &'a [u8]) -> Self {
        Self(buf)
    }

    /// Raw UDP datagram bytes (8-byte header + payload).
    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Source UDP port (host byte order).
    #[inline(always)]
    pub const fn src_port(&self) -> u16 {
        u16::from_be_bytes([self.0[0], self.0[1]])
    }

    /// Destination UDP port (host byte order).
    #[inline(always)]
    pub const fn dst_port(&self) -> u16 {
        u16::from_be_bytes([self.0[2], self.0[3]])
    }

    /// Total UDP length in bytes (`8..=65535`, header + payload).
    #[inline(always)]
    pub const fn len(&self) -> u16 {
        u16::from_be_bytes([self.0[4], self.0[5]])
    }

    /// Returns `true` when the UDP payload is empty (`len() == 8`).
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len() <= UDP_HEADER_LEN as u16
    }

    /// Stored 16-bit UDP checksum (`0` means disabled for IPv4 per RFC 768).
    #[inline(always)]
    pub const fn checksum(&self) -> u16 {
        u16::from_be_bytes([self.0[6], self.0[7]])
    }

    /// UDP payload slice immediately following the 8-byte header.
    #[inline(always)]
    pub fn payload(&self) -> &'a [u8] {
        &self.0[UDP_HEADER_LEN..]
    }

    /// Verifies the UDP checksum against an IPv4 pseudo-header.
    /// Per RFC 768, a stored checksum of `0x0000` is optional/valid on IPv4.
    #[inline]
    pub fn verify_ipv4_checksum(&self, src_ip: [u8; 4], dst_ip: [u8; 4]) -> bool {
        if self.checksum() == 0 {
            return true;
        }
        let pseudo = ipv4_pseudo_checksum(src_ip, dst_ip, 17, self.len());
        let sum = checksum_accumulate_u64(self.0);
        finish_checksum(pseudo + sum) == 0
    }

    /// Verifies the UDP checksum against an IPv6 pseudo-header (mandatory per RFC 8200).
    #[inline]
    pub fn verify_ipv6_checksum(&self, src_ip: [u8; 16], dst_ip: [u8; 16]) -> bool {
        if self.checksum() == 0 {
            return false;
        }
        let pseudo = ipv6_pseudo_checksum(src_ip, dst_ip, 17, self.len() as u32);
        let sum = checksum_accumulate_u64(self.0);
        finish_checksum(pseudo + sum) == 0
    }
}
