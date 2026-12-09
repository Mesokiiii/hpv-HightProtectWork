//! Zero-copy mutable IPv6 packet view (`Ipv6PacketMut<'a>`).

use crate::net::packet::PacketError;

use super::ipv6::{validate_ipv6, Ipv6Packet, IPV6_HEADER_LEN};

/// Zero-copy mutable view over a validated IPv6 packet buffer.
#[derive(Debug, PartialEq, Eq)]
pub struct Ipv6PacketMut<'a>(&'a mut [u8]);

impl<'a> Ipv6PacketMut<'a> {
    /// Parses and validates a mutable IPv6 packet buffer in-place.
    #[inline]
    pub fn parse(buf: &'a mut [u8]) -> Result<Self, PacketError> {
        let total = validate_ipv6(buf)?;
        Ok(Self(&mut buf[..total]))
    }

    #[inline(always)]
    pub fn as_packet(&self) -> Ipv6Packet<'_> {
        Ipv6Packet::from_validated(self.0)
    }

    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8] {
        self.0
    }

    #[inline(always)]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        self.0
    }

    /// Rewrites source and destination IPv6 addresses in-place.
    #[inline]
    pub fn set_src_dst(&mut self, new_src: [u8; 16], new_dst: [u8; 16]) {
        self.0[8..24].copy_from_slice(&new_src);
        self.0[24..40].copy_from_slice(&new_dst);
    }

    #[inline(always)]
    pub fn set_hop_limit(&mut self, hop_limit: u8) {
        self.0[7] = hop_limit;
    }

    #[inline(always)]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.0[IPV6_HEADER_LEN..]
    }
}
