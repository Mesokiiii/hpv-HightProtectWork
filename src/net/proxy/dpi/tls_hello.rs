//! Zero-copy TLS Record & ClientHello SNI (RFC 6066) offset extractor.

pub const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
pub const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
pub const TLS_EXT_SERVER_NAME: u16 = 0x0000;
pub const SNI_HOST_NAME_TYPE: u8 = 0x00;
pub const TLS_RECORD_HEADER_LEN: usize = 5;

/// Parsed 5-byte TLS record layer header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecordHeader {
    pub content_type: u8,
    pub version: [u8; 2],
    pub length: u16,
}

/// Parses a 5-byte TLS record header without allocation.
#[inline]
pub fn parse_record_header(buf: &[u8]) -> Option<TlsRecordHeader> {
    if buf.len() < TLS_RECORD_HEADER_LEN || buf[1] != 0x03 || buf[2] > 0x03 {
        return None;
    }
    Some(TlsRecordHeader {
        content_type: buf[0],
        version: [buf[1], buf[2]],
        length: u16::from_be_bytes([buf[3], buf[4]]),
    })
}

/// Fast check whether `buf` begins with a TLS Handshake ClientHello record.
#[inline]
pub fn is_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 9
        && buf[0] == TLS_CONTENT_HANDSHAKE
        && buf[1] == 0x03
        && buf[2] <= 0x03
        && buf[5] == TLS_HANDSHAKE_CLIENT_HELLO
}

/// Locates the SNI `host_name` byte range `(sni_start, sni_end)` inside a raw
/// TLS ClientHello record (`buf`) with zero heap allocations.
///
/// The returned offsets index directly into `buf`, so `&buf[sni_start..sni_end]`
/// is the exact ASCII SNI hostname bytes.
pub fn find_sni_offset(buf: &[u8]) -> Option<(usize, usize)> {
    let hdr = parse_record_header(buf)?;
    if hdr.content_type != TLS_CONTENT_HANDSHAKE || buf.len() < 9 {
        return None;
    }
    let rec_end = TLS_RECORD_HEADER_LEN.checked_add(hdr.length as usize)?;
    if rec_end > buf.len() || rec_end < 9 || buf[5] != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }

    let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
    let hs_end = 9usize.checked_add(hs_len)?;
    if hs_end > rec_end {
        return None;
    }

    // Skip legacy_version (2) + random (32), then session_id (u8), cipher_suites (u16),
    // and compression_methods (u8).
    let pos = 9usize.checked_add(34)?;
    if pos > hs_end {
        return None;
    }
    let pos = skip_len1(buf, pos, hs_end)?;
    let pos = skip_len2(buf, pos, hs_end)?;
    let mut pos = skip_len1(buf, pos, hs_end)?;

    if pos + 2 > hs_end {
        return None;
    }
    let ext_total = read_u16(buf, pos);
    pos += 2;
    let ext_end = pos.checked_add(ext_total)?;
    if ext_end > hs_end {
        return None;
    }

    while pos + 4 <= ext_end {
        let etype = read_u16(buf, pos) as u16;
        let elen = read_u16(buf, pos + 2);
        pos += 4;
        let next = pos.checked_add(elen)?;
        if next > ext_end {
            return None;
        }
        if etype == TLS_EXT_SERVER_NAME {
            return parse_sni_extension(buf, pos, next);
        }
        pos = next;
    }
    None
}

/// Zero-copy convenience wrapper returning the SNI hostname as `&str`.
#[inline]
pub fn extract_sni(buf: &[u8]) -> Option<&str> {
    let (start, end) = find_sni_offset(buf)?;
    core::str::from_utf8(&buf[start..end]).ok()
}

fn parse_sni_extension(buf: &[u8], start: usize, end: usize) -> Option<(usize, usize)> {
    if start + 2 > end {
        return None;
    }
    let mut pos = start + 2;
    let list_end = pos.checked_add(read_u16(buf, start))?;
    if list_end > end {
        return None;
    }
    while pos + 3 <= list_end {
        let name_type = buf[pos];
        let name_len = read_u16(buf, pos + 1);
        pos += 3;
        let name_end = pos.checked_add(name_len)?;
        if name_end > list_end {
            return None;
        }
        if name_type == SNI_HOST_NAME_TYPE && name_len > 0 {
            return Some((pos, name_end));
        }
        pos = name_end;
    }
    None
}

#[inline]
fn read_u16(buf: &[u8], pos: usize) -> usize {
    u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize
}

#[inline]
fn skip_len1(buf: &[u8], pos: usize, end: usize) -> Option<usize> {
    if pos + 1 > end {
        return None;
    }
    let next = pos.checked_add(1)?.checked_add(buf[pos] as usize)?;
    if next <= end { Some(next) } else { None }
}

#[inline]
fn skip_len2(buf: &[u8], pos: usize, end: usize) -> Option<usize> {
    if pos + 2 > end {
        return None;
    }
    let next = pos.checked_add(2)?.checked_add(read_u16(buf, pos))?;
    if next <= end { Some(next) } else { None }
}
