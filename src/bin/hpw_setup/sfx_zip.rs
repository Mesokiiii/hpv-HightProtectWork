//! Authenticode-safe SFX trailer locator and pure-Rust STORED ZIP reader.

#[path = "sfx_validate.rs"]
mod validate;

use std::collections::HashSet;

use new_hpw::crypto::hash::blake3::blake3_hash;
use new_hpw::updater::self_upd::authenticode::inspect_pe_authenticode;

pub use validate::validate_entry_name;
use validate::{crc32, ct_eq_32, u16_le, u32_le, u64_le};

pub const SFX_MAGIC: &[u8; 8] = b"NHPWSFX1";
pub const TRAILER_LEN: usize = 56;
pub const MAX_EXE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TOTAL_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;
const EOCD_SIG: u32 = 0x0605_4B50;
const CD_SIG: u32 = 0x0201_4B50;
const LH_SIG: u32 = 0x0403_4B50;

pub struct SfxEntry<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

pub fn extract_sfx_entries(exe_bytes: &[u8]) -> Result<Vec<SfxEntry<'_>>, String> {
    if exe_bytes.len() as u64 > MAX_EXE_BYTES {
        return Err("SFX executable exceeds 256 MiB limit".into());
    }
    parse_stored_zip(locate_verified_zip(exe_bytes)?)
}

fn locate_verified_zip(exe: &[u8]) -> Result<&[u8], String> {
    let pe = inspect_pe_authenticode(exe);
    let cert_end = (pe.has_certificate() && (pe.cert_table_offset as usize) <= exe.len())
        .then_some(pe.cert_table_offset as usize);
    for end in [cert_end, Some(exe.len())].into_iter().flatten() {
        if end < TRAILER_LEN { continue; }
        let max_pos = end - TRAILER_LEN;
        for pos in (max_pos.saturating_sub(64)..=max_pos).rev() {
            if &exe[pos..pos + 8] != SFX_MAGIC { continue; }
            let (Ok(z_off), Ok(z_len)) =
                (usize::try_from(u64_le(exe, pos + 8)), usize::try_from(u64_le(exe, pos + 16)))
            else { continue; };
            let Some(z_end) = z_off.checked_add(z_len).filter(|&e| z_len > 0 && e <= pos) else {
                continue;
            };
            let expected: [u8; 32] = exe[pos + 24..pos + 56].try_into().unwrap();
            let slice = &exe[z_off..z_end];
            if ct_eq_32(&blake3_hash(slice), &expected) { return Ok(slice); }
        }
    }
    Err("valid NHPWSFX1 SFX trailer not found or BLAKE3 verification failed".into())
}

fn parse_stored_zip(zip: &[u8]) -> Result<Vec<SfxEntry<'_>>, String> {
    if zip.len() < 22 { return Err("SFX ZIP payload too short".into()); }
    let min_eocd = zip.len().saturating_sub(22 + 65_535);
    let eocd = (min_eocd..=zip.len() - 22)
        .rev()
        .find(|&p| u32_le(zip, p) == EOCD_SIG && (u16_le(zip, p + 20) as usize) == zip.len() - p - 22)
        .ok_or_else(|| "ZIP EOCD record not found".to_string())?;
    let (disk, cd_disk) = (u16_le(zip, eocd + 4), u16_le(zip, eocd + 6));
    let (disk_count, count) = (u16_le(zip, eocd + 8) as usize, u16_le(zip, eocd + 10) as usize);
    if disk != 0 || cd_disk != 0 || disk_count != count {
        return Err("multi-disk ZIP archives are not supported".into());
    }
    let cd_size = u32_le(zip, eocd + 12) as usize;
    let cd_off = u32_le(zip, eocd + 16) as usize;
    let cd_end = cd_off.checked_add(cd_size).filter(|&e| count > 0 && e <= eocd)
        .ok_or_else(|| "ZIP central directory out of bounds or empty".to_string())?;
    let mut entries = Vec::with_capacity(count);
    let mut seen = HashSet::with_capacity(count);
    let mut ranges = Vec::with_capacity(count);
    let (mut cur, mut total_bytes) = (cd_off, 0u64);
    for _ in 0..count {
        let (entry, next_cur, span) = parse_cd_entry(zip, cur, cd_off, cd_end)?;
        if !seen.insert(entry.name) {
            return Err(format!("duplicate ZIP entry: {}", entry.name));
        }
        total_bytes = total_bytes
            .checked_add(entry.data.len() as u64)
            .filter(|&t| t <= MAX_TOTAL_EXTRACTED_BYTES)
            .ok_or_else(|| "SFX extracted size exceeds 512 MiB limit".to_string())?;
        ranges.push(span);
        entries.push(entry);
        cur = next_cur;
    }
    if cur != cd_end {
        return Err("ZIP central directory size mismatch".into());
    }
    ranges.sort_unstable_by_key(|&(start, _)| start);
    for w in ranges.windows(2) {
        if w[0].1 > w[1].0 {
            return Err("overlapping ZIP entry ranges detected".into());
        }
    }
    Ok(entries)
}

fn parse_cd_entry(
    zip: &[u8], cur: usize, cd_off: usize, cd_end: usize,
) -> Result<(SfxEntry<'_>, usize, (usize, usize)), String> {
    if cur + 46 > cd_end || u32_le(zip, cur) != CD_SIG {
        return Err("invalid ZIP central directory header".into());
    }
    let (method, crc) = (u16_le(zip, cur + 10), u32_le(zip, cur + 16));
    let (comp, uncomp) = (u32_le(zip, cur + 20) as usize, u32_le(zip, cur + 24) as usize);
    let (nlen, xlen, clen) =
        (u16_le(zip, cur + 28) as usize, u16_le(zip, cur + 30) as usize, u16_le(zip, cur + 32) as usize);
    let lh = u32_le(zip, cur + 42) as usize;
    if method != 0 || comp != uncomp {
        return Err("only STORED (method 0) ZIP entries are supported".into());
    }
    let nend = cur.checked_add(46).and_then(|v| v.checked_add(nlen)).filter(|&e| e <= cd_end)
        .ok_or_else(|| "CD filename out of bounds".to_string())?;
    let name = std::str::from_utf8(&zip[cur + 46..nend]).map_err(|_| "non-UTF8 ZIP filename")?;
    validate_entry_name(name)?;
    let next_cur = nend.checked_add(xlen).and_then(|v| v.checked_add(clen)).filter(|&e| e <= cd_end)
        .ok_or_else(|| "CD entry exceeds bounds".to_string())?;
    if lh.checked_add(30).is_none_or(|e| e > cd_off) || u32_le(zip, lh) != LH_SIG || u16_le(zip, lh + 8) != 0 {
        return Err(format!("invalid local file header for {name}"));
    }
    let (lh_nlen, lh_xlen) = (u16_le(zip, lh + 26) as usize, u16_le(zip, lh + 28) as usize);
    let data_off = lh.checked_add(30).and_then(|v| v.checked_add(lh_nlen)).and_then(|v| v.checked_add(lh_xlen))
        .filter(|&e| e <= cd_off).ok_or_else(|| format!("local header bounds error for {name}"))?;
    if lh_nlen != nlen || &zip[lh + 30..lh + 30 + lh_nlen] != name.as_bytes() {
        return Err(format!("local header filename mismatch for {name}"));
    }
    let data_end = data_off.checked_add(uncomp).filter(|&e| e <= cd_off)
        .ok_or_else(|| format!("entry data overlaps CD or out of bounds for {name}"))?;
    let data = &zip[data_off..data_end];
    if crc32(data) != crc { return Err(format!("CRC32 mismatch for {name}")); }
    Ok((SfxEntry { name, data }, next_cur, (lh, data_end)))
}
