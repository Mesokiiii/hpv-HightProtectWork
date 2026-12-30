//! Zero-dependency pure-Rust ZIP archive writer (Method 0 STORE + IEEE 802.3 CRC-32).
//! Enforces explicit `executable` mode bits; rejects leading `/`, duplicates, traversal, >65535 entries, >4 GiB.

use std::collections::BTreeSet;

const LFH_SIG: u32 = 0x0403_4B50;
const CDFH_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;
const VER_NEEDED: u16 = 20;
const VER_MADE_BY: u16 = (3 << 8) | 20;
const FLAG_UTF8: u16 = 0x0800;
const DOS_TIME: u16 = 0x0000;
const DOS_DATE: u16 = 0x5C21;
const EXT_ATTR_REG_644: u32 = 0o100_644 << 16;
const EXT_ATTR_REG_755: u32 = 0o100_755 << 16;

/// Validated ZIP archive entry with explicit Unix executable mode flag.
#[derive(Debug, Clone, Copy)]
pub struct ZipEntry<'a> { pub name: &'a str, pub data: &'a [u8], pub executable: bool }

const CRC32_TABLE: [u32; 256] = {
    let (mut t, mut i) = ([0u32; 256], 0usize);
    while i < 256 {
        let (mut c, mut b) = (i as u32, 0);
        while b < 8 { c = if (c & 1) != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 }; b += 1; }
        t[i] = c; i += 1;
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

#[inline] fn u16le(out: &mut Vec<u8>, v: u16) { out.extend_from_slice(&v.to_le_bytes()); }
#[inline] fn u32le(out: &mut Vec<u8>, v: u32) { out.extend_from_slice(&v.to_le_bytes()); }

fn sanitize_zip_name(raw_name: &str) -> Result<String, String> {
    if raw_name.bytes().any(|b| b < 0x20 || b == 0x7F) { return Err("zip entry name contains forbidden control byte".into()); }
    let norm = raw_name.replace('\\', "/");
    if norm.starts_with('/') { return Err(format!("absolute zip entry path rejected: {raw_name}")); }
    if norm.is_empty() || norm.len() > u16::MAX as usize || norm.contains(':') { return Err(format!("invalid zip entry name: {raw_name}")); }
    if norm.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") { return Err(format!("unsafe zip entry path component: {raw_name}")); }
    Ok(norm)
}

/// Encodes validated [`ZipEntry`] items into a Method-0 STORE ZIP archive.
pub fn write_store_zip_entries_checked(entries: &[ZipEntry<'_>]) -> Result<Vec<u8>, String> {
    if entries.len() > u16::MAX as usize { return Err(format!("zip entry count {} exceeds 65535 limit", entries.len())); }
    let (mut seen, mut clean, mut total_check) = (BTreeSet::new(), Vec::with_capacity(entries.len()), 22u64);
    for entry in entries {
        let name = sanitize_zip_name(entry.name)?;
        if !seen.insert(name.clone()) { return Err(format!("duplicate zip entry name: {name}")); }
        if entry.data.len() > u32::MAX as usize { return Err(format!("zip entry '{name}' exceeds 4 GiB limit")); }
        let rec_len = 76u64.checked_add((name.len() as u64) * 2).and_then(|v| v.checked_add(entry.data.len() as u64)).ok_or("zip archive size overflow")?;
        total_check = total_check.checked_add(rec_len).ok_or("zip archive size overflow")?;
        if total_check > u32::MAX as u64 { return Err("zip archive exceeds 4 GiB limit".into()); }
        clean.push((name, entry.data, entry.executable));
    }
    encode_zip_entries(&clean, total_check as usize)
}

/// Encodes `(relative_path, content)` entries (non-executable `0o644`) into a checked ZIP archive.
pub fn write_store_zip_checked(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, String> {
    let wrapped: Vec<ZipEntry<'_>> = entries.iter().map(|&(name, data)| ZipEntry { name, data, executable: false }).collect();
    write_store_zip_entries_checked(&wrapped)
}

/// Encodes valid `(relative_path, content)` entries (non-executable `0o644`), skipping invalid ones.
pub fn write_store_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut seen, mut clean) = (BTreeSet::new(), Vec::new());
    for &(raw_name, data) in entries {
        if clean.len() >= u16::MAX as usize || data.len() > u32::MAX as usize { break; }
        if let Ok(name) = sanitize_zip_name(raw_name) { if seen.insert(name.clone()) { clean.push((name, data, false)); } }
    }
    encode_zip_entries(&clean, 1024).unwrap_or_default()
}

fn encode_zip_entries(entries: &[(String, &[u8], bool)], est: usize) -> Result<Vec<u8>, String> {
    let (mut out, mut cd) = (Vec::with_capacity(est), Vec::with_capacity(entries.len()));
    for (name, data, exec) in entries {
        let nb = name.as_bytes();
        let (crc, size) = (crc32_ieee(data), u32::try_from(data.len()).map_err(|_| "zip entry exceeds 4 GiB limit")?);
        let off = u32::try_from(out.len()).map_err(|_| "zip archive offset exceeds 4 GiB limit")?;
        u32le(&mut out, LFH_SIG);
        for v in [VER_NEEDED, FLAG_UTF8, 0, DOS_TIME, DOS_DATE] { u16le(&mut out, v); }
        for v in [crc, size, size] { u32le(&mut out, v); }
        u16le(&mut out, u16::try_from(nb.len()).map_err(|_| "zip filename too long")?);
        u16le(&mut out, 0);
        out.extend_from_slice(nb); out.extend_from_slice(data);
        cd.push((name.as_str(), crc, size, off, *exec));
    }
    let cd_offset = u32::try_from(out.len()).map_err(|_| "zip central dir offset exceeds 4 GiB")?;
    for (name, crc, size, off, exec) in &cd {
        let nb = name.as_bytes();
        u32le(&mut out, CDFH_SIG);
        for v in [VER_MADE_BY, VER_NEEDED, FLAG_UTF8, 0, DOS_TIME, DOS_DATE] { u16le(&mut out, v); }
        for v in [*crc, *size, *size] { u32le(&mut out, v); }
        for v in [nb.len() as u16, 0, 0, 0, 0] { u16le(&mut out, v); }
        u32le(&mut out, if *exec { EXT_ATTR_REG_755 } else { EXT_ATTR_REG_644 });
        u32le(&mut out, *off);
        out.extend_from_slice(nb);
    }
    let cd_size = u32::try_from(out.len()).map_err(|_| "zip archive exceeds 4 GiB limit")?.checked_sub(cd_offset).ok_or("zip central dir overflow")?;
    let count = u16::try_from(cd.len()).map_err(|_| "zip entry count exceeds 65535 limit")?;
    u32le(&mut out, EOCD_SIG);
    for v in [0, 0, count, count] { u16le(&mut out, v); }
    u32le(&mut out, cd_size); u32le(&mut out, cd_offset); u16le(&mut out, 0);
    Ok(out)
}
