//! Zero-allocation NAT translation results and `RoutingEngine` integration hook.

use super::engine::TunNatEngine;
use super::flow::FlowKey;
use crate::net::packet::{
    extract_qname, DnsHeader, Ipv4Packet, TcpSegment, UdpDatagram, IPPROTO_TCP, IPPROTO_UDP,
};

#[inline]
pub(super) fn extract_dns_query_qname(payload: &[u8], out: &mut [u8; 256]) -> usize {
    if let Ok(hdr) = DnsHeader::parse(payload) {
        if hdr.is_query() && hdr.qdcount == 1 {
            if let Ok(n) = extract_qname(payload, out) {
                return n;
            }
        }
    }
    0
}
use crate::net::tun::TunError;
use crate::routing::{RouteAction, RouteContext, RoutingEngine};

/// Zero-allocation result of outbound IPv4 SNAT + optional DNS QNAME inspection.
#[derive(Copy, Clone, Debug)]
pub struct OutboundNatResult {
    pub orig_key: FlowKey,
    pub nat_port: u16,
    pub route_action: u8,
    pub is_new_flow: bool,
    pub dns_qname_len: u16,
    pub dns_qname: [u8; 256],
}

impl OutboundNatResult {
    /// Returns the extracted DNS query domain (if this was a UDP/53 DNS query).
    #[inline]
    pub fn dns_qname(&self) -> Option<&str> {
        let len = self.dns_qname_len as usize;
        if len == 0 {
            return None;
        }
        core::str::from_utf8(&self.dns_qname[..len]).ok()
    }

    /// Decodes `route_action` into `crate::routing::RouteAction`.
    #[inline]
    pub fn action(&self) -> Option<RouteAction> {
        RouteAction::from_u8(self.route_action)
    }
}

/// Zero-allocation result of inbound IPv4 reverse-NAT translation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct InboundNatResult {
    pub orig_key: FlowKey,
    pub nat_port: u16,
    pub route_action: u8,
}

impl InboundNatResult {
    /// Decodes `route_action` into `crate::routing::RouteAction`.
    #[inline]
    pub fn action(&self) -> Option<RouteAction> {
        RouteAction::from_u8(self.route_action)
    }
}

impl<const CAP: usize> TunNatEngine<CAP> {
    /// Classify an outbound IPv4 packet via `RoutingEngine` (including UDP/53 DNS QNAME),
    /// then apply O(1) SNAT unless `RouteAction::Block` is returned.
    pub fn process_outbound_ipv4_routed(
        &mut self,
        pkt: &mut [u8],
        now_ms: u64,
        router: &RoutingEngine,
        process_name: Option<&str>,
    ) -> Result<OutboundNatResult, TunError> {
        let ip = Ipv4Packet::parse(pkt).map_err(|_| TunError::MalformedPacket)?;
        if ip.more_fragments() || ip.frag_offset() != 0 {
            return Err(TunError::MalformedPacket);
        }
        let src_ip = ip.src_ip();
        let dst_ip = ip.dst_ip();
        let proto = ip.protocol();
        let mut dns_qname = [0u8; 256];
        let mut dns_qname_len = 0u16;
        let (src_port, dst_port) = match proto {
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
        let domain = if dns_qname_len > 0 {
            core::str::from_utf8(&dns_qname[..dns_qname_len as usize]).ok()
        } else {
            None
        };
        let ctx = RouteContext {
            domain,
            dst_ip_v4: Some(dst_ip),
            dst_ip_v6: None,
            dst_port,
            process_name,
        };
        let action = router.decide(&ctx);
        if action == RouteAction::Block {
            return Ok(OutboundNatResult {
                orig_key: FlowKey::new(
                    u32::from_be_bytes(src_ip),
                    u32::from_be_bytes(dst_ip),
                    src_port,
                    dst_port,
                    proto,
                ),
                nat_port: 0,
                route_action: RouteAction::Block.as_u8(),
                is_new_flow: false,
                dns_qname_len,
                dns_qname,
            });
        }
        self.process_outbound_ipv4(pkt, now_ms, action.as_u8())
    }
}
