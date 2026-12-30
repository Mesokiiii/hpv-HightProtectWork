//! Zero-copy O(1) inbound IPv4 reverse-NAT with strict 5-tuple symmetry validation.

use super::engine::TunNatEngine;
use super::result::InboundNatResult;
use crate::net::packet::{
    Ipv4PacketMut, TcpSegment, TcpSegmentMut, UdpDatagram, UdpDatagramMut, IPPROTO_TCP,
    IPPROTO_UDP,
};
use crate::net::tun::TunError;

impl<const CAP: usize> TunNatEngine<CAP> {
    /// Inbound reverse-NAT: O(1) direct-array lookup by `dst_port`, strict 5-tuple
    /// symmetry validation, and in-place RFC 1624 incremental rewrite restoring
    /// original client `dst_ip`/`dst_port` with valid IPv4 & L4 checksums.
    pub fn process_inbound_ipv4(
        &mut self,
        pkt: &mut [u8],
        now_ms: u64,
    ) -> Result<Option<InboundNatResult>, TunError> {
        let mut ip = Ipv4PacketMut::parse(pkt).map_err(|_| TunError::MalformedPacket)?;
        if ip.as_packet().more_fragments() || ip.as_packet().frag_offset() != 0 {
            return Err(TunError::MalformedPacket);
        }
        let old_src = ip.src_ip();
        let old_dst = ip.dst_ip();
        let proto = ip.protocol();
        let total_len = ip.total_len() as u64;

        if old_dst != self.nat_ip {
            return Ok(None);
        }
        let (src_port, dst_port) = match proto {
            IPPROTO_TCP => {
                let tcp = TcpSegment::parse(ip.payload()).map_err(|_| TunError::MalformedPacket)?;
                (tcp.src_port(), tcp.dst_port())
            }
            IPPROTO_UDP => {
                let udp =
                    UdpDatagram::parse(ip.payload()).map_err(|_| TunError::MalformedPacket)?;
                (udp.src_port(), udp.dst_port())
            }
            other => return Err(TunError::UnsupportedProtocol(other)),
        };

        let Some(entry) = self.table.lookup_by_nat_port_mut(dst_port) else {
            return Ok(None);
        };
        if entry.key.proto != proto
            || entry.key.dst_ip != u32::from_be_bytes(old_src)
            || entry.key.dst_port != src_port
        {
            return Ok(None);
        }

        entry.last_seen_ms = now_ms;
        entry.bytes_rx = entry.bytes_rx.saturating_add(total_len);
        let orig_key = entry.key;
        let route_action = entry.route_action;
        let orig_src_ip = orig_key.src_ip.to_be_bytes();
        let orig_src_port = orig_key.src_port;

        ip.rewrite_src_dst_incremental(old_src, orig_src_ip);
        match proto {
            IPPROTO_TCP => {
                let mut tcp = TcpSegmentMut::parse(ip.payload_mut())
                    .map_err(|_| TunError::MalformedPacket)?;
                tcp.update_checksum_ipv4_addrs_incremental(old_src, old_dst, old_src, orig_src_ip);
                tcp.rewrite_dst_port_incremental(orig_src_port);
            }
            IPPROTO_UDP => {
                let mut udp = UdpDatagramMut::parse(ip.payload_mut())
                    .map_err(|_| TunError::MalformedPacket)?;
                udp.update_checksum_ipv4_addrs_incremental(old_src, old_dst, old_src, orig_src_ip);
                udp.rewrite_dst_port_incremental(orig_src_port);
            }
            _ => unreachable!(),
        }
        Ok(Some(InboundNatResult { orig_key, nat_port: dst_port, route_action }))
    }
}
