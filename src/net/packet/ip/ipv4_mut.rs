//! Zero-copy mutable IPv4 packet view with O(1) RFC 1624 incremental NAT updates.

use crate::lowlevel::bits::endian::{load_u16_be, store_u16_be};
use crate::net::packet::checksum::rfc1071::{
    incremental_update_u16, incremental_update_u32, internet_checksum,
};
use crate::net::packet::PacketError;

use super::ipv4::{validate_ipv4, Ipv4Packet};

/// Zero-copy mutable view over a validated IPv4 packet buffer.
#[derive(Debug, PartialEq, Eq)]
pub struct Ipv4PacketMut<'a>(&'a mut [u8]);

impl<'a> Ipv4PacketMut<'a> {
    /// Parses and validates a mutable IPv4 packet buffer in-place.
    #[inline]
    pub fn parse(buf: &'a mut [u8]) -> Result<Self, PacketError> {
        let total_len = validate_ipv4(buf)?;
        Ok(Self(&mut buf[..total_len]))
    }

    #[inline(always)]
    pub fn as_packet(&self) -> Ipv4Packet<'_> {
        Ipv4Packet::from_validated(self.0)
    }

    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8] {
        self.0
    }

    #[inline(always)]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        self.0
    }

    #[inline(always)]
    pub fn ihl(&self) -> u8 {
        self.0[0] & 0x0F
    }

    #[inline(always)]
    pub fn ihl_bytes(&self) -> usize {
        (self.ihl() as usize) * 4
    }

    #[inline(always)]
    pub fn dscp(&self) -> u8 {
        self.0[1] >> 2
    }

    #[inline(always)]
    pub fn total_len(&self) -> u16 {
        load_u16_be(&self.0[2..])
    }

    #[inline(always)]
    pub fn ttl(&self) -> u8 {
        self.0[8]
    }

    #[inline(always)]
    pub fn protocol(&self) -> u8 {
        self.0[9]
    }

    #[inline(always)]
    pub fn checksum(&self) -> u16 {
        load_u16_be(&self.0[10..])
    }

    #[inline(always)]
    pub fn src_ip(&self) -> [u8; 4] {
        [self.0[12], self.0[13], self.0[14], self.0[15]]
    }

    #[inline(always)]
    pub fn dst_ip(&self) -> [u8; 4] {
        [self.0[16], self.0[17], self.0[18], self.0[19]]
    }

    #[inline(always)]
    pub fn payload(&self) -> &[u8] {
        &self.0[self.ihl_bytes()..]
    }

    #[inline(always)]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        let off = self.ihl_bytes();
        &mut self.0[off..]
    }

    #[inline]
    pub fn verify_checksum(&self) -> bool {
        internet_checksum(&self.0[..self.ihl_bytes()]) == 0
    }

    /// Rewrites `src_ip` and `dst_ip` in-place and updates the IPv4 header
    /// checksum in O(1) using RFC 1624 incremental checksum deltas.
    #[inline]
    pub fn rewrite_src_dst_incremental(&mut self, new_src: [u8; 4], new_dst: [u8; 4]) {
        let old_src = u32::from_be_bytes(self.src_ip());
        let old_dst = u32::from_be_bytes(self.dst_ip());
        let sum = incremental_update_u32(self.checksum(), old_src, u32::from_be_bytes(new_src));
        let sum = incremental_update_u32(sum, old_dst, u32::from_be_bytes(new_dst));
        store_u16_be(&mut self.0[10..], sum);
        self.0[12..16].copy_from_slice(&new_src);
        self.0[16..20].copy_from_slice(&new_dst);
    }

    /// Updates TTL in-place with an O(1) RFC 1624 header checksum delta.
    #[inline]
    pub fn set_ttl_incremental(&mut self, new_ttl: u8) {
        let proto = self.0[9];
        let old_word = u16::from_be_bytes([self.0[8], proto]);
        let new_word = u16::from_be_bytes([new_ttl, proto]);
        let new_sum = incremental_update_u16(self.checksum(), old_word, new_word);
        self.0[8] = new_ttl;
        store_u16_be(&mut self.0[10..], new_sum);
    }

    /// Recomputes and writes the full IPv4 header checksum from scratch.
    #[inline]
    pub fn recompute_checksum(&mut self) {
        self.0[10] = 0;
        self.0[11] = 0;
        let csum = internet_checksum(&self.0[..self.ihl_bytes()]);
        store_u16_be(&mut self.0[10..], csum);
    }
}
