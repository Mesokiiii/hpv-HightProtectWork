//! Zero-copy O(1) IPv4 outbound SNAT engine with RFC 1624 incremental rewrites & DNS inspection.

use super::flow::FlowKey;
use super::result::{extract_dns_query_qname, OutboundNatResult};
use super::table::NatTable;
use crate::net::packet::{
    Ipv4PacketMut, TcpSegment, TcpSegmentMut, UdpDatagram, UdpDatagramMut, IPPROTO_TCP,
    IPPROTO_UDP,
};
use crate::net::tun::TunError;

/// Default fixed capacity of `TunNatEngine`'s O(1) Robin-Hood NAT table (4096 slots).
pub const DEFAULT_NAT_CAP: usize = 4096;
/// Default ephemeral NAT port range start (`40000..44096`).
pub const DEFAULT_NAT_PORT_BASE: u16 = 40_000;

/// Zero-allocation-per-packet IPv4 TCP/UDP NAT engine backed by `NatTable<CAP>`.
pub struct TunNatEngine<const CAP: usize = DEFAULT_NAT_CAP> {
    pub(crate) nat_ip: [u8; 4],
    pub(crate) table: Box<NatTable<CAP>>,
}

impl<const CAP: usize> TunNatEngine<CAP> {
    /// Create a NAT engine rewriting outbound sources to `nat_ip` and ports `40000..`.
    pub fn new(nat_ip: [u8; 4]) -> Self {
        Self::with_port_base(nat_ip, DEFAULT_NAT_PORT_BASE)
    }

    /// Create a NAT engine with an explicit ephemeral `port_base`.
    pub fn with_port_base(nat_ip: [u8; 4], port_base: u16) -> Self {
        Self {
            nat_ip,
            table: NatTable::new_boxed(port_base),
        }
    }

    #[inline(always)]
    pub const fn nat_ip(&self) -> [u8; 4] {
        self.nat_ip
    }

    #[inline(always)]
    pub fn table(&self) -> &NatTable<CAP> {
        &self.table
    }

    #[inline(always)]
    pub fn table_mut(&mut self) -> &mut NatTable<CAP> {
        &mut self.table
    }

    #[inline]
    pub fn evict_expired(&mut self, now_ms: u64, ttl_ms: u64) -> usize {
        self.table.evict_expired(now_ms, ttl_ms)
    }

    /// Outbound SNAT: track 5-tuple in O(1), inspect UDP/53 DNS QNAME, and rewrite
    /// `src_ip`/`src_port` in-place via RFC 1624 incremental IPv4 & L4 checksum updates.
    pub fn process_outbound_ipv4(
        &mut self,
        pkt: &mut [u8],
        now_ms: u64,
        route_action: u8,
    ) -> Result<OutboundNatResult, TunError> {
        let mut ip = Ipv4PacketMut::parse(pkt).map_err(|_| TunError::MalformedPacket)?;
        if ip.as_packet().more_fragments() || ip.as_packet().frag_offset() != 0 {
            return Err(TunError::MalformedPacket);
        }
        let old_src = ip.src_ip();
        let old_dst = ip.dst_ip();
        let proto = ip.protocol();
        let total_len = ip.total_len() as u64;

        let mut dns_qname = [0u8; 256];
        let mut dns_qname_len = 0u16;
        let (old_sport, old_dport) = match proto {
            IPPROTO_TCP => {
                let tcp = TcpSegment::parse(ip.payload()).map_err(|_| TunError::MalformedPacket)?;
                (tcp.src_port(), tcp.dst_port())
            }
            IPPROTO_UDP => {
                let udp =
                    UdpDatagram::parse(ip.payload()).map_err(|_| TunError::MalformedPacket)?;
                if udp.dst_port() == 53 {
                    dns_qname_len = extract_dns_query_qname(udp.payload(), &mut dns_qname) as u16;
                }
                (udp.src_port(), udp.dst_port())
            }
            other => return Err(TunError::UnsupportedProtocol(other)),
        };

        let key = FlowKey::new(
            u32::from_be_bytes(old_src),
            u32::from_be_bytes(old_dst),
            old_sport,
            old_dport,
            proto,
        );
        let (entry, is_new_flow) = self.table.lookup_or_insert(key, now_ms, route_action)?;
        entry.bytes_tx = entry.bytes_tx.saturating_add(total_len);
        let nat_port = entry.nat_port;
        let effective_action = entry.route_action;

        let new_src = self.nat_ip;
        ip.rewrite_src_dst_incremental(new_src, old_dst);
        match proto {
            IPPROTO_TCP => {
                let mut tcp = TcpSegmentMut::parse(ip.payload_mut())
                    .map_err(|_| TunError::MalformedPacket)?;
                tcp.update_checksum_ipv4_addrs_incremental(old_src, old_dst, new_src, old_dst);
                tcp.rewrite_src_port_incremental(nat_port);
            }
            IPPROTO_UDP => {
                let mut udp = UdpDatagramMut::parse(ip.payload_mut())
                    .map_err(|_| TunError::MalformedPacket)?;
                udp.update_checksum_ipv4_addrs_incremental(old_src, old_dst, new_src, old_dst);
                udp.rewrite_src_port_incremental(nat_port);
            }
            _ => unreachable!(),
        }
        Ok(OutboundNatResult {
            orig_key: key,
            nat_port,
            route_action: effective_action,
            is_new_flow,
            dns_qname_len,
            dns_qname,
        })
    }
}
