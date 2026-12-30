//! Tests for zero-allocation DNS QNAME extraction and pointer-loop defenses.

use crate::net::packet::transport::dns::{extract_qname, parse_dns_question, DnsHeader};
use crate::net::packet::PacketError;

#[test]
fn dns_qname_extraction_and_valid_compression() {
    let mut pkt = [0u8; 33];
    pkt[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
    pkt[12..29].copy_from_slice(b"\x03www\x07example\x03com\x00");
    pkt[29..31].copy_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt[31..33].copy_from_slice(&1u16.to_be_bytes()); // QCLASS = IN

    let hdr = DnsHeader::parse(&pkt).unwrap();
    assert!(hdr.is_query());
    assert_eq!(hdr.id, 0x1234);

    let mut out = [0u8; 256];
    let n = extract_qname(&pkt, &mut out).unwrap();
    assert_eq!(&out[..n], b"www.example.com");
    let q = parse_dns_question(&pkt, &mut out).unwrap();
    assert_eq!((q.name_len, q.qtype, q.qclass), (15, 1, 1));

    // Forward compression pointer (offset 16 -> 24) must be rejected.
    let mut fwd = [0u8; 32];
    fwd[5] = 1;
    fwd[12..18].copy_from_slice(&[3, b'a', b'p', b'i', 0xC0, 24]);
    fwd[18..22].copy_from_slice(&[0, 28, 0, 1]); // AAAA / IN
    fwd[24..29].copy_from_slice(b"\x03org\x00");
    assert_eq!(parse_dns_question(&fwd, &mut out), Err(PacketError::DnsPointerLoop));

    // Reject '.', NUL, and ASCII control bytes inside labels.
    let mut bad_lbl = [0u8; 20];
    bad_lbl[5] = 1;
    bad_lbl[12..17].copy_from_slice(b"\x03a.b\x00");
    assert_eq!(extract_qname(&bad_lbl, &mut out), Err(PacketError::InvalidDnsLabel));
    bad_lbl[14] = 0x00;
    assert_eq!(extract_qname(&bad_lbl, &mut out), Err(PacketError::InvalidDnsLabel));
    bad_lbl[14] = 0x0A;
    assert_eq!(extract_qname(&bad_lbl, &mut out), Err(PacketError::InvalidDnsLabel));
}

#[test]
fn dns_rejects_pointer_loops_header_jumps_and_malformed_labels() {
    let mut out = [0u8; 256];

    // Self-pointer loop: offset 12 -> 12.
    let mut self_loop = [0u8; 16];
    self_loop[5] = 1;
    self_loop[12..14].copy_from_slice(&[0xC0, 12]);
    assert_eq!(extract_qname(&self_loop, &mut out), Err(PacketError::DnsPointerLoop));

    // Two-node cycle: offset 12 -> 14 -> 12.
    let mut cycle = [0u8; 18];
    cycle[5] = 1;
    cycle[12..16].copy_from_slice(&[0xC0, 14, 0xC0, 12]);
    assert_eq!(extract_qname(&cycle, &mut out), Err(PacketError::DnsPointerLoop));

    // Label-into-back-pointer cycle: offset 12 has "a" + ptr back to 12.
    let mut label_cycle = [0u8; 18];
    label_cycle[5] = 1;
    label_cycle[12..16].copy_from_slice(&[1, b'a', 0xC0, 12]);
    assert_eq!(extract_qname(&label_cycle, &mut out), Err(PacketError::DnsPointerLoop));

    // Pointer into 12-byte DNS header rejected.
    let mut hdr_ptr = [0u8; 16];
    hdr_ptr[5] = 1;
    hdr_ptr[12..14].copy_from_slice(&[0xC0, 4]);
    assert_eq!(extract_qname(&hdr_ptr, &mut out), Err(PacketError::DnsPointerLoop));

    // Reserved label bits (0x40 / 0x80) rejected.
    let mut bad_tag = [0u8; 16];
    bad_tag[5] = 1;
    bad_tag[12] = 0x41;
    assert_eq!(extract_qname(&bad_tag, &mut out), Err(PacketError::InvalidDnsLabel));

    // QDCOUNT == 0 rejected.
    let empty_q = [0u8; 16];
    assert_eq!(extract_qname(&empty_q, &mut out), Err(PacketError::DnsNoQuestion));

    // Overlong QNAME (> 255 bytes) rejected.
    let mut too_long = [b'a'; 300];
    too_long[..12].fill(0);
    too_long[5] = 1;
    too_long[12] = 60;
    too_long[73] = 60;
    too_long[134] = 60;
    too_long[195] = 60;
    too_long[256] = 20;
    too_long[277] = 0;
    assert_eq!(extract_qname(&too_long, &mut out), Err(PacketError::DnsNameTooLong));
}
