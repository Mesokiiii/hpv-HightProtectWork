//! Zero-copy TCP segment view (`TcpSegment<'a>`) and flag bitmasks.

use crate::net::packet::checksum::rfc1071::{
    finish_checksum, ipv4_pseudo_checksum, ipv6_pseudo_checksum,
};
use crate::net::packet::checksum::swar_sum::checksum_accumulate_u64;
use crate::net::packet::PacketError;

pub use super::tcp_mut::TcpSegmentMut;

pub const TCP_MIN_HEADER_LEN: usize = 20;

/// TCP header flag bitmasks (byte 13).
pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;
pub const URG: u8 = 0x20;
pub const ECE: u8 = 0x40;
pub const CWR: u8 = 0x80;

#[inline]
pub(super) fn validate_tcp(buf: &[u8]) -> Result<usize, PacketError> {
    if buf.len() < TCP_MIN_HEADER_LEN {
        return Err(PacketError::Truncated);
    }
    let hdr_len = ((buf[12] >> 4) as usize) * 4;
    if hdr_len < TCP_MIN_HEADER_LEN {
        return Err(PacketError::InvalidHeaderLen(hdr_len));
    }
    if hdr_len > buf.len() {
        return Err(PacketError::InvalidLength {
            declared: hdr_len,
            available: buf.len(),
        });
    }
    Ok(hdr_len)
}

/// Zero-copy immutable view over a validated TCP segment slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSegment<'a>(&'a [u8]);

impl<'a> TcpSegment<'a> {
    pub const FIN: u8 = FIN;
    pub const SYN: u8 = SYN;
    pub const RST: u8 = RST;
    pub const PSH: u8 = PSH;
    pub const ACK: u8 = ACK;
    pub const URG: u8 = URG;
    pub const ECE: u8 = ECE;
    pub const CWR: u8 = CWR;

    /// Parses and validates a TCP segment without copying or allocating.
    #[inline]
    pub fn parse(buf: &'a [u8]) -> Result<Self, PacketError> {
        validate_tcp(buf)?;
        Ok(Self(buf))
    }

    #[inline(always)]
    pub(super) const fn from_validated(buf: &'a [u8]) -> Self { Self(buf) }

    #[inline(always)]
    pub const fn as_bytes(&self) -> &'a [u8] { self.0 }

    #[inline(always)]
    pub const fn src_port(&self) -> u16 { u16::from_be_bytes([self.0[0], self.0[1]]) }

    #[inline(always)]
    pub const fn dst_port(&self) -> u16 { u16::from_be_bytes([self.0[2], self.0[3]]) }

    #[inline(always)]
    pub const fn seq(&self) -> u32 {
        u32::from_be_bytes([self.0[4], self.0[5], self.0[6], self.0[7]])
    }

    #[inline(always)]
    pub const fn ack(&self) -> u32 {
        u32::from_be_bytes([self.0[8], self.0[9], self.0[10], self.0[11]])
    }

    /// Data offset in 32-bit words (`5..=15`).
    #[inline(always)]
    pub const fn data_offset(&self) -> u8 { self.0[12] >> 4 }

    #[inline(always)]
    pub const fn header_len(&self) -> usize { (self.data_offset() as usize) * 4 }

    #[inline(always)]
    pub const fn flags(&self) -> u8 { self.0[13] }

    #[inline(always)]
    pub const fn has_flag(&self, mask: u8) -> bool { (self.0[13] & mask) == mask }

    #[inline(always)]
    pub const fn window(&self) -> u16 { u16::from_be_bytes([self.0[14], self.0[15]]) }

    #[inline(always)]
    pub const fn checksum(&self) -> u16 { u16::from_be_bytes([self.0[16], self.0[17]]) }

    #[inline(always)]
    pub const fn urgent_ptr(&self) -> u16 { u16::from_be_bytes([self.0[18], self.0[19]]) }

    #[inline(always)]
    pub fn options(&self) -> &'a [u8] { &self.0[TCP_MIN_HEADER_LEN..self.header_len()] }

    #[inline(always)]
    pub fn payload(&self) -> &'a [u8] { &self.0[self.header_len()..] }

    /// Verifies the TCP checksum against an IPv4 pseudo-header using SWAR RFC 1071.
    #[inline]
    pub fn verify_ipv4_checksum(&self, src_ip: [u8; 4], dst_ip: [u8; 4]) -> bool {
        if self.0.len() > u16::MAX as usize {
            return false;
        }
        let pseudo = ipv4_pseudo_checksum(src_ip, dst_ip, 6, self.0.len() as u16);
        finish_checksum(pseudo + checksum_accumulate_u64(self.0)) == 0
    }

    /// Verifies the TCP checksum against an IPv6 pseudo-header using SWAR RFC 1071.
    #[inline]
    pub fn verify_ipv6_checksum(&self, src_ip: [u8; 16], dst_ip: [u8; 16]) -> bool {
        let pseudo = ipv6_pseudo_checksum(src_ip, dst_ip, 6, self.0.len() as u32);
        finish_checksum(pseudo + checksum_accumulate_u64(self.0)) == 0
    }
}
