//! Zero-copy, zero-allocation DNS wire-format query inspector with
//! strict RFC 1035 compression pointer-loop defense.

use crate::lowlevel::bits::endian::load_u16_be;
use crate::net::packet::PacketError;

pub const DNS_HEADER_LEN: usize = 12;
pub const DNS_MAX_NAME_LEN: usize = 255;
pub const DNS_MAX_JUMPS: u8 = 16;

/// Decoded 12-byte DNS message header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsHeader {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    #[inline]
    pub fn parse(buf: &[u8]) -> Result<Self, PacketError> {
        if buf.len() < DNS_HEADER_LEN {
            return Err(PacketError::Truncated);
        }
        Ok(Self {
            id: load_u16_be(&buf[0..]),
            flags: load_u16_be(&buf[2..]),
            qdcount: load_u16_be(&buf[4..]),
            ancount: load_u16_be(&buf[6..]),
            nscount: load_u16_be(&buf[8..]),
            arcount: load_u16_be(&buf[10..]),
        })
    }

    #[inline(always)]
    pub const fn is_response(&self) -> bool { (self.flags & 0x8000) != 0 }

    #[inline(always)]
    pub const fn is_query(&self) -> bool { !self.is_response() }
}

/// Decoded metadata for the first DNS Question entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name_len: usize,
    pub qtype: u16,
    pub qclass: u16,
}

fn decode_qname_internal(
    buf: &[u8],
    out: &mut [u8; 256],
) -> Result<(usize, usize), PacketError> {
    if DnsHeader::parse(buf)?.qdcount == 0 {
        return Err(PacketError::DnsNoQuestion);
    }
    let (mut pos, mut written, mut jumps) = (DNS_HEADER_LEN, 0usize, 0u8);
    let mut wire_end: Option<usize> = None;
    let mut visited = [0u64; 8]; // 512-bit stack visited-offset bitset

    loop {
        if pos >= buf.len() {
            return Err(PacketError::Truncated);
        }
        if pos < 512 {
            let bit = 1u64 << (pos & 63);
            if (visited[pos >> 6] & bit) != 0 {
                return Err(PacketError::DnsPointerLoop);
            }
            visited[pos >> 6] |= bit;
        }
        let tag = buf[pos];
        if tag == 0 {
            return Ok((written, wire_end.unwrap_or(pos + 1)));
        }
        let hi_bits = tag & 0xC0;
        if hi_bits == 0xC0 {
            if pos + 1 >= buf.len() {
                return Err(PacketError::Truncated);
            }
            let ptr = (((tag & 0x3F) as usize) << 8) | (buf[pos + 1] as usize);
            jumps = jumps.wrapping_add(1);
            if ptr < DNS_HEADER_LEN || ptr >= pos || jumps > DNS_MAX_JUMPS {
                return Err(PacketError::DnsPointerLoop);
            }
            wire_end.get_or_insert(pos + 2);
            pos = ptr;
            continue;
        }
        if hi_bits != 0 {
            return Err(PacketError::InvalidDnsLabel);
        }
        let len = tag as usize;
        let end = pos + 1 + len;
        if end > buf.len() {
            return Err(PacketError::Truncated);
        }
        let sep = usize::from(written > 0);
        if written + sep + len > DNS_MAX_NAME_LEN {
            return Err(PacketError::DnsNameTooLong);
        }
        let label = &buf[pos + 1..end];
        if label.iter().any(|&b| b == b'.' || b == 0 || b < 0x20 || b == 0x7F) {
            return Err(PacketError::InvalidDnsLabel);
        }
        if sep != 0 {
            out[written] = b'.';
            written += 1;
        }
        out[written..written + len].copy_from_slice(label);
        written += len;
        pos = end;
    }
}

/// Extracts the first DNS Question QNAME into `out` as dot-separated labels
/// (e.g. `b"www.example.com"`), returning the byte length written.
/// Zero heap allocations, zero `snprintf`, immune to pointer-loop DoS.
#[inline]
pub fn extract_qname(udp_payload: &[u8], out: &mut [u8; 256]) -> Result<usize, PacketError> {
    Ok(decode_qname_internal(udp_payload, out)?.0)
}

/// Extracts the first DNS Question QNAME into `out` plus trailing `QTYPE`/`QCLASS`.
#[inline]
pub fn parse_dns_question(
    udp_payload: &[u8],
    out: &mut [u8; 256],
) -> Result<DnsQuestion, PacketError> {
    let (name_len, wire_end) = decode_qname_internal(udp_payload, out)?;
    if wire_end + 4 > udp_payload.len() {
        return Err(PacketError::Truncated);
    }
    Ok(DnsQuestion {
        name_len,
        qtype: load_u16_be(&udp_payload[wire_end..]),
        qclass: load_u16_be(&udp_payload[wire_end + 2..]),
    })
}
