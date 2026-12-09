//! Zero-copy mutable UDP datagram view with O(1) RFC 1624 NAT checksum updates.

use crate::lowlevel::bits::endian::{load_u16_be, store_u16_be};
use crate::net::packet::checksum::rfc1071::{
    finish_udp_checksum, incremental_update_udp_u16, incremental_update_udp_u32,
    ipv4_pseudo_checksum,
};
use crate::net::packet::checksum::swar_sum::checksum_accumulate_u64;
use crate::net::packet::PacketError;

use super::udp::{validate_udp, UdpDatagram, UDP_HEADER_LEN};

/// Zero-copy mutable view over a validated UDP datagram buffer.
#[derive(Debug, PartialEq, Eq)]
pub struct UdpDatagramMut<'a>(&'a mut [u8]);

impl<'a> UdpDatagramMut<'a> {
    #[inline]
    pub fn parse(buf: &'a mut [u8]) -> Result<Self, PacketError> {
        let declared = validate_udp(buf)?;
        Ok(Self(&mut buf[..declared]))
    }

    #[inline(always)]
    pub fn as_datagram(&self) -> UdpDatagram<'_> {
        UdpDatagram::from_validated(self.0)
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
    pub fn len(&self) -> u16 {
        load_u16_be(&self.0[4..])
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() <= UDP_HEADER_LEN as u16
    }

    #[inline(always)]
    pub fn checksum(&self) -> u16 {
        load_u16_be(&self.0[6..])
    }

    #[inline(always)]
    pub fn payload(&self) -> &[u8] {
        &self.0[UDP_HEADER_LEN..]
    }

    #[inline(always)]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.0[UDP_HEADER_LEN..]
    }

    /// Rewrites both `src_port` and `dst_port` and updates the UDP checksum
    /// in O(1) via RFC 1624 (preserving `0x0000` and mapping `0x0000` -> `0xFFFF`).
    #[inline]
    pub fn rewrite_port_incremental(&mut self, new_src: u16, new_dst: u16) {
        let csum = incremental_update_udp_u16(self.checksum(), self.src_port(), new_src);
        let csum = incremental_update_udp_u16(csum, self.dst_port(), new_dst);
        store_u16_be(&mut self.0[0..], new_src);
        store_u16_be(&mut self.0[2..], new_dst);
        store_u16_be(&mut self.0[6..], csum);
    }

    /// Rewrites `src_port` and updates the UDP checksum in O(1) via RFC 1624.
    #[inline]
    pub fn rewrite_src_port_incremental(&mut self, new_src: u16) {
        let csum = incremental_update_udp_u16(self.checksum(), self.src_port(), new_src);
        store_u16_be(&mut self.0[0..], new_src);
        store_u16_be(&mut self.0[6..], csum);
    }

    /// Rewrites `dst_port` and updates the UDP checksum in O(1) via RFC 1624.
    #[inline]
    pub fn rewrite_dst_port_incremental(&mut self, new_dst: u16) {
        let csum = incremental_update_udp_u16(self.checksum(), self.dst_port(), new_dst);
        store_u16_be(&mut self.0[2..], new_dst);
        store_u16_be(&mut self.0[6..], csum);
    }

    /// Updates the UDP checksum in O(1) for an IPv4 NAT address rewrite.
    #[inline]
    pub fn update_checksum_ipv4_addrs_incremental(
        &mut self,
        old_src: [u8; 4],
        old_dst: [u8; 4],
        new_src: [u8; 4],
        new_dst: [u8; 4],
    ) {
        let csum = incremental_update_udp_u32(
            self.checksum(),
            u32::from_be_bytes(old_src),
            u32::from_be_bytes(new_src),
        );
        let csum = incremental_update_udp_u32(
            csum,
            u32::from_be_bytes(old_dst),
            u32::from_be_bytes(new_dst),
        );
        store_u16_be(&mut self.0[6..], csum);
    }

    /// Recomputes and writes the full UDP checksum over the IPv4 pseudo-header.
    #[inline]
    pub fn recompute_ipv4_checksum(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4]) {
        self.0[6] = 0;
        self.0[7] = 0;
        let pseudo = ipv4_pseudo_checksum(src_ip, dst_ip, 17, self.len());
        let csum = finish_udp_checksum(pseudo + checksum_accumulate_u64(self.0));
        store_u16_be(&mut self.0[6..], csum);
    }
}
