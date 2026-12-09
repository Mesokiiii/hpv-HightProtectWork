//! Unit tests for SOCKS5, HTTP CONNECT, and pure-Rust TLS DPI bypass.

mod test_extra;
mod test_proxy_dpi;

/// Builds a realistic RFC 8446 / RFC 6066 TLS 1.3 ClientHello record containing
/// GREASE, ALPN, Server Name Indication (`sni`), and `supported_versions`.
pub(super) fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let mut exts = Vec::new();
    // 1. GREASE extension (0x0A0A, empty)
    exts.extend_from_slice(&[0x0A, 0x0A, 0x00, 0x00]);
    // 2. ALPN extension (0x0010): "h2"
    exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']);
    // 3. SNI extension (0x0000)
    if !sni.is_empty() {
        let host = sni.as_bytes();
        let entry_len = host.len() as u16;
        let list_len = entry_len + 3;
        let ext_len = list_len + 2;
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&entry_len.to_be_bytes());
        exts.extend_from_slice(host);
    }
    // 4. supported_versions extension (0x002B): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(&[0x42u8; 32]); // 32-byte random
    body.push(32); // legacy_session_id len
    body.extend_from_slice(&[0xAAu8; 32]); // 32-byte session_id
    // cipher_suites: TLS_AES_256_GCM_SHA384 (0x1302), TLS_CHACHA20_POLY1305_SHA256 (0x1303)
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header: type=0x01 (ClientHello) + u24 length
    let hs_len = body.len();
    let mut handshake = Vec::with_capacity(4 + hs_len);
    handshake.push(0x01);
    handshake.push(((hs_len >> 16) & 0xFF) as u8);
    handshake.push(((hs_len >> 8) & 0xFF) as u8);
    handshake.push((hs_len & 0xFF) as u8);
    handshake.extend_from_slice(&body);

    // TLS Record header: Handshake (0x16), legacy TLS 1.0 (0x0301), u16 length
    let mut rec = Vec::with_capacity(5 + handshake.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    rec.extend_from_slice(&handshake);
    rec
}

/// Validates every fragmented TLS record header and reassembles their payloads.
pub(super) fn reassemble_tls_records(records: &[Vec<u8>]) -> (Vec<u8>, [u8; 2]) {
    assert!(!records.is_empty());
    let ver = [records[0][1], records[0][2]];
    let mut payload = Vec::new();
    for rec in records {
        assert!(rec.len() >= 6, "TLS fragment must have 5B header + >=1B payload");
        assert_eq!(rec[0], 0x16, "must be TLS Handshake record");
        assert_eq!([rec[1], rec[2]], ver, "record version mismatch");
        let declared = u16::from_be_bytes([rec[3], rec[4]]) as usize;
        assert_eq!(declared, rec.len() - 5, "declared record len must match slice");
        payload.extend_from_slice(&rec[5..]);
    }
    (payload, ver)
}
