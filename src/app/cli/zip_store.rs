//! Zero-dependency pure-Rust ZIP archive writer (Method 0 STORE + IEEE 802.3 CRC-32).
//!
//! Produces standard PKWARE APPNOTE ZIP archives with UTF-8 filename flags (`0x0800`),
//! deterministic DOS timestamps, and Unix attributes compatible with Windows Explorer,
//! 7-Zip, macOS Archive Utility, and Linux `unzip`.

const LFH_SIG: u32 = 0x0403_4B50;
const CDFH_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;
const VER_NEEDED: u16 = 20;
const VER_MADE_BY: u16 = (3 << 8) | 20; // Unix + ZIP 2.0
const FLAG_UTF8: u16 = 0x0800;
const DOS_TIME: u16 = 0x0000; // 00:00:00
const DOS_DATE: u16 = 0x5C21; // 2026-01-01
const EXT_ATTR_REG_644: u32 = 0o100_644 << 16;
const EXT_ATTR_REG_755: u32 = 0o100_755 << 16;

const CRC32_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut b = 0;
        while b < 8 {
            c = if (c & 1) != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            b += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// Computes the standard IEEE 802.3 (ZIP / PNG / Ethernet) CRC-32 checksum.
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data { crc = CRC32_TABLE[((crc as u8) ^ b) as usize] ^ (crc >> 8); }
    !crc
}

#[inline]
fn u16le(out: &mut Vec<u8>, v: u16) { out.extend_from_slice(&v.to_le_bytes()); }
#[inline]
fn u32le(out: &mut Vec<u8>, v: u32) { out.extend_from_slice(&v.to_le_bytes()); }

fn sanitize_zip_name(raw_name: &str) -> Result<String, String> {
    if raw_name.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err("zip entry name contains forbidden control byte".into());
    }
    let norm = raw_name.replace('\\', "/");
    let trimmed = norm.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.len() > u16::MAX as usize || trimmed.contains(':') {
        return Err(format!("invalid zip entry name: {raw_name}"));
    }
    if trimmed.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return Err(format!("unsafe zip entry path component: {raw_name}"));
    }
    Ok(trimmed.to_owned())
}

#[inline]
fn unix_ext_attr(name: &str) -> u32 {
    let base = name.rsplit('/').next().unwrap_or(name);
    let is_exec = !base.contains('.') || base.to_ascii_lowercase().ends_with(".exe");
    if is_exec { EXT_ATTR_REG_755 } else { EXT_ATTR_REG_644 }
}

/// Encodes validated `(relative_path, content)` entries into a Method-0 STORE ZIP archive,
/// rejecting `..` path traversal components or control bytes.
pub fn write_store_zip_checked(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, String> {
    let mut clean = Vec::with_capacity(entries.len());
    for &(raw_name, data) in entries { clean.push((sanitize_zip_name(raw_name)?, data)); }
    Ok(encode_zip_entries(&clean))
}

/// Encodes `(relative_path, content)` entries into a valid Method-0 STORE ZIP archive,
/// skipping any entry with invalid path components (`..`) or control bytes.
pub fn write_store_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let clean: Vec<(String, &[u8])> = entries.iter()
        .filter_map(|&(raw_name, data)| sanitize_zip_name(raw_name).ok().map(|n| (n, data)))
        .collect();
    encode_zip_entries(&clean)
}

fn encode_zip_entries(entries: &[(String, &[u8])]) -> Vec<u8> {
    let est: usize = entries.iter().map(|(n, d)| n.len() * 2 + d.len() + 80).sum();
    let mut out = Vec::with_capacity(est + 32);
    let mut cd: Vec<(&str, u32, u32, u32)> = Vec::with_capacity(entries.len());
    for (name, data) in entries {
        let nb = name.as_bytes();
        let (crc, size, off) = (crc32_ieee(data), data.len() as u32, out.len() as u32);
        u32le(&mut out, LFH_SIG);
        for v in [VER_NEEDED, FLAG_UTF8, 0, DOS_TIME, DOS_DATE] { u16le(&mut out, v); }
        for v in [crc, size, size] { u32le(&mut out, v); }
        u16le(&mut out, nb.len() as u16);
        u16le(&mut out, 0);
        out.extend_from_slice(nb);
        out.extend_from_slice(data);
        cd.push((name.as_str(), crc, size, off));
    }
    let cd_offset = out.len() as u32;
    for (name, crc, size, off) in &cd {
        let nb = name.as_bytes();
        u32le(&mut out, CDFH_SIG);
        for v in [VER_MADE_BY, VER_NEEDED, FLAG_UTF8, 0, DOS_TIME, DOS_DATE] { u16le(&mut out, v); }
        for v in [*crc, *size, *size] { u32le(&mut out, v); }
        for v in [nb.len() as u16, 0, 0, 0, 0] { u16le(&mut out, v); }
        u32le(&mut out, unix_ext_attr(name));
        u32le(&mut out, *off);
        out.extend_from_slice(nb);
    }
    let cd_size = (out.len() as u32).saturating_sub(cd_offset);
    let count = cd.len().min(u16::MAX as usize) as u16;
    u32le(&mut out, EOCD_SIG);
    for v in [0, 0, count, count] { u16le(&mut out, v); }
    u32le(&mut out, cd_size);
    u32le(&mut out, cd_offset);
    u16le(&mut out, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::{crc32_ieee, write_store_zip, write_store_zip_checked, EXT_ATTR_REG_644, EXT_ATTR_REG_755};

    #[test]
    fn ieee_crc32_and_store_zip_structure_and_security() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        let z = write_store_zip(&[("a.txt", b"hello"), ("sub\\b.bin", b"\x01\x02\x03")]);
        assert_eq!(&z[0..4], b"PK\x03\x04");
        let eocd = z.len() - 22;
        assert_eq!(&z[eocd..eocd + 4], b"PK\x05\x06");
        assert_eq!(u16::from_le_bytes([z[eocd + 10], z[eocd + 11]]), 2);
        let cd_off = u32::from_le_bytes(z[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        assert_eq!(&z[cd_off..cd_off + 4], b"PK\x01\x02");
        assert!(write_store_zip_checked(&[("../evil.txt", b"x")]).is_err());
        assert!(write_store_zip_checked(&[("a\x00b.txt", b"x")]).is_err());
        let z2 = write_store_zip_checked(&[("hpw-ui", b"elf"), ("partner_bootstrap.json", b"{}")]).unwrap();
        let e2 = z2.len() - 22;
        let cd2 = u32::from_le_bytes(z2[e2 + 16..e2 + 20].try_into().unwrap()) as usize;
        assert_eq!(u32::from_le_bytes(z2[cd2 + 38..cd2 + 42].try_into().unwrap()), EXT_ATTR_REG_755);
        let cd2_next = cd2 + 46 + "hpw-ui".len();
        assert_eq!(u32::from_le_bytes(z2[cd2_next + 38..cd2_next + 42].try_into().unwrap()), EXT_ATTR_REG_644);
    }
}
