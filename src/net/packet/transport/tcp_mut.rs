//! Zero-copy mutable TCP segment view with O(1) RFC 1624 NAT checksum updates.

use crate::lowlevel::bits::endian::{load_u16_be, store_u16_be};
use crate::net::packet::checksum::rfc1071::{
    finish_checksum, incremental_update_u16, incremental_update_u32, ipv4_pseudo_checksum,
};
use crate::net::packet::checksum::swar_sum::checksum_accumulate_u64;
use crate::net::packet::PacketError;

use super::tcp::{validate_tcp, TcpSegment};

/// Zero-copy mutable view over a validated TCP segment buffer.
#[derive(Debug, PartialEq, Eq)]
pub struct TcpSegmentMut<'a>(&'a mut [u8]);

impl<'a> TcpSegmentMut<'a> {
    #[inline]
    pub fn parse(buf: &'a mut [u8]) -> Result<Self, PacketError> {
        validate_tcp(buf)?;
        Ok(Self(buf))
    }

    #[inline(always)]
    pub fn as_segment(&self) -> TcpSegment<'_> {
        TcpSegment::from_validated(self.0)
    }

    #[inline(always)]
    pub fn src_port(&self) -> u16 {
        load_u16_be(&self.0[0..])
    }

    #[inline(always)]
    pub fn dst_port(&self) -> u16 {
        load_u16_be(&self.0[2..])
    }

    #[inline(always)]
    pub fn flags(&self) -> u8 {
        self.0[13]
    }

    #[inline(always)]
    pub fn checksum(&self) -> u16 {
        load_u16_be(&self.0[16..])
    }

    #[inline(always)]
    pub fn header_len(&self) -> usize {
        ((self.0[12] >> 4) as usize) * 4
    }

    #[inline(always)]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        let off = self.header_len();
        &mut self.0[off..]
    }

    /// Rewrites `src_port` and updates the TCP checksum in O(1) via RFC 1624.
    #[inline]
    pub fn rewrite_src_port_incremental(&mut self, new_src: u16) {
        let new_sum = incremental_update_u16(self.checksum(), self.src_port(), new_src);
        store_u16_be(&mut self.0[0..], new_src);
        store_u16_be(&mut self.0[16..], new_sum);
    }

    /// Rewrites `dst_port` and updates the TCP checksum in O(1) via RFC 1624.
    #[inline]
    pub fn rewrite_dst_port_incremental(&mut self, new_dst: u16) {
        let new_sum = incremental_update_u16(self.checksum(), self.dst_port(), new_dst);
        store_u16_be(&mut self.0[2..], new_dst);
        store_u16_be(&mut self.0[16..], new_sum);
    }

    /// Rewrites both `src_port` and `dst_port` and updates TCP checksum in O(1).
    #[inline]
    pub fn rewrite_ports_incremental(&mut self, new_src: u16, new_dst: u16) {
        let sum = incremental_update_u16(self.checksum(), self.src_port(), new_src);
        let sum = incremental_update_u16(sum, self.dst_port(), new_dst);
        store_u16_be(&mut self.0[0..], new_src);
        store_u16_be(&mut self.0[2..], new_dst);
        store_u16_be(&mut self.0[16..], sum);
    }

    /// Updates the TCP checksum in O(1) for an IPv4 NAT address rewrite.
    #[inline]
    pub fn update_checksum_ipv4_addrs_incremental(
        &mut self,
        old_src: [u8; 4],
        old_dst: [u8; 4],
        new_src: [u8; 4],
        new_dst: [u8; 4],
    ) {
        let sum = incremental_update_u32(
            self.checksum(),
            u32::from_be_bytes(old_src),
            u32::from_be_bytes(new_src),
        );
        let sum = incremental_update_u32(
            sum,
            u32::from_be_bytes(old_dst),
            u32::from_be_bytes(new_dst),
        );
        store_u16_be(&mut self.0[16..], sum);
    }

    /// Recomputes and writes the full TCP checksum over the IPv4 pseudo-header.
    #[inline]
    pub fn recompute_ipv4_checksum(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4]) {
        debug_assert!(self.0.len() <= u16::MAX as usize);
        self.0[16] = 0;
        self.0[17] = 0;
        let pseudo = ipv4_pseudo_checksum(src_ip, dst_ip, 6, self.0.len() as u16);
        let csum = finish_checksum(pseudo + checksum_accumulate_u64(self.0));
        store_u16_be(&mut self.0[16..], csum);
    }
}
