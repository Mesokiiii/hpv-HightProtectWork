//! Authenticode-safe SFX trailer locator and pure-Rust STORED ZIP reader.

use new_hpw::crypto::hash::blake3::blake3_hash;
use new_hpw::updater::self_upd::authenticode::inspect_pe_authenticode;

pub const SFX_MAGIC: &[u8; 8] = b"NHPWSFX1";
pub const TRAILER_LEN: usize = 56;
const EOCD_SIG: u32 = 0x0605_4B50;
const CD_SIG: u32 = 0x0201_4B50;
const LH_SIG: u32 = 0x0403_4B50;

pub struct SfxEntry<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

pub fn extract_sfx_entries(exe_bytes: &[u8]) -> Result<Vec<SfxEntry<'_>>, String> {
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
    let count = u16_le(zip, eocd + 10) as usize;
    let cd_size = u32_le(zip, eocd + 12) as usize;
    let cd_off = u32_le(zip, eocd + 16) as usize;
    let cd_end = cd_off.checked_add(cd_size).filter(|&e| count > 0 && e <= eocd)
        .ok_or_else(|| "ZIP central directory out of bounds or empty".to_string())?;
    let mut entries = Vec::with_capacity(count);
    let mut cur = cd_off;
    for _ in 0..count {
        let (entry, next_cur) = parse_cd_entry(zip, cur, cd_end)?;
        if entries.iter().any(|e: &SfxEntry<'_>| e.name == entry.name) {
            return Err(format!("duplicate ZIP entry: {}", entry.name));
        }
        entries.push(entry);
        cur = next_cur;
    }
    Ok(entries)
}

fn parse_cd_entry(zip: &[u8], cur: usize, cd_end: usize) -> Result<(SfxEntry<'_>, usize), String> {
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
    if lh + 30 > zip.len() || u32_le(zip, lh) != LH_SIG || u16_le(zip, lh + 8) != 0 {
        return Err(format!("invalid local file header for {name}"));
    }
    let (lh_nlen, lh_xlen) = (u16_le(zip, lh + 26) as usize, u16_le(zip, lh + 28) as usize);
    let data_off = lh.checked_add(30).and_then(|v| v.checked_add(lh_nlen)).and_then(|v| v.checked_add(lh_xlen))
        .filter(|&e| e <= zip.len()).ok_or_else(|| format!("local header bounds error for {name}"))?;
    if lh_nlen != nlen || &zip[lh + 30..lh + 30 + lh_nlen] != name.as_bytes() {
        return Err(format!("local header filename mismatch for {name}"));
    }
    let data_end = data_off.checked_add(uncomp).filter(|&e| e <= zip.len())
        .ok_or_else(|| format!("entry data out of bounds for {name}"))?;
    let data = &zip[data_off..data_end];
    if crc32(data) != crc { return Err(format!("CRC32 mismatch for {name}")); }
    Ok((SfxEntry { name, data }, next_cur))
}

pub fn validate_entry_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty() && name != "." && !name.contains("..")
        && name.bytes().all(|b| (0x20..=0x7E).contains(&b) && !matches!(b, b'/' | b'\\' | b':'));
    if ok { Ok(()) } else { Err(format!("unsafe ZIP entry name rejected: {name:?}")) }
}

pub fn crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let (mut c, mut k) = (i as u32, 0);
            while k < 8 {
                c = if (c & 1) != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data { crc = TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8); }
    !crc
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 { diff |= a[i] ^ b[i]; }
    std::hint::black_box(diff) == 0
}

fn u16_le(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o], b[o + 1]]) }
fn u32_le(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }
fn u64_le(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }
