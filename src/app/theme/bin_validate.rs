//! Strict binary header/chunk validators for PNG, WebP, and WOFF2 theme assets.

use super::quota::ThemeError;

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1A\n";
const MAX_IMG_DIM: u32 = 4096;
const MAX_IMG_PIXELS: u64 = 16_000_000;
const MAX_WOFF2_SFNT_BYTES: u32 = 4 * 1024 * 1024;
const WOFF2_HEADER_LEN: usize = 48;

const CRC32_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let (mut c, mut b) = (i as u32, 0);
        while b < 8 { c = if (c & 1) != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 }; b += 1; }
        t[i] = c;
        i += 1;
    }
    t
};

#[inline]
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data { crc = CRC32_TABLE[((crc as u8) ^ b) as usize] ^ (crc >> 8); }
    !crc
}

fn check_dims(w: u32, h: u32, kind: &str) -> Result<(), ThemeError> {
    if w == 0 || h == 0 || w > MAX_IMG_DIM || h > MAX_IMG_DIM {
        return Err(ThemeError::UnsafeAsset(format!("{kind} dimensions out of bounds ({w}x{h})")));
    }
    if (w as u64).saturating_mul(h as u64) > MAX_IMG_PIXELS {
        return Err(ThemeError::UnsafeAsset(format!("{kind} exceeds 16M pixel cap ({w}x{h})")));
    }
    Ok(())
}

/// Validates PNG signature, exact chunk framing/CRCs, `IHDR` bounds, and exact trailing `IEND`.
pub(super) fn validate_png(bytes: &[u8]) -> Result<(), ThemeError> {
    if bytes.len() < 45 || &bytes[..8] != PNG_MAGIC {
        return Err(ThemeError::UnsafeAsset("invalid PNG signature or truncated header".into()));
    }
    let (mut pos, mut chunk_idx, mut saw_ihdr, mut saw_iend) = (8usize, 0usize, false, false);
    while pos < bytes.len() {
        let hdr_end = pos.checked_add(8).ok_or_else(|| ThemeError::UnsafeAsset("PNG offset overflow".into()))?;
        if hdr_end > bytes.len() { return Err(ThemeError::UnsafeAsset("truncated PNG chunk header".into())); }
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]) as usize;
        let ctype = &bytes[pos + 4..pos + 8];
        if !ctype.iter().all(u8::is_ascii_alphabetic) {
            return Err(ThemeError::UnsafeAsset("invalid PNG chunk type".into()));
        }
        let data_end = hdr_end.checked_add(len).ok_or_else(|| ThemeError::UnsafeAsset("PNG chunk overflow".into()))?;
        let crc_end = data_end.checked_add(4).ok_or_else(|| ThemeError::UnsafeAsset("PNG CRC overflow".into()))?;
        if crc_end > bytes.len() { return Err(ThemeError::UnsafeAsset("truncated PNG chunk body".into())); }
        let data = &bytes[hdr_end..data_end];
        let got_crc = u32::from_be_bytes([bytes[data_end], bytes[data_end + 1], bytes[data_end + 2], bytes[data_end + 3]]);
        if crc32_ieee(&bytes[pos + 4..data_end]) != got_crc {
            return Err(ThemeError::UnsafeAsset("PNG chunk CRC mismatch".into()));
        }
        if chunk_idx == 0 {
            if ctype != b"IHDR" || len != 13 {
                return Err(ThemeError::UnsafeAsset("PNG must begin with 13-byte IHDR".into()));
            }
            let w = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            let h = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
            check_dims(w, h, "PNG")?;
            saw_ihdr = true;
        } else if ctype == b"IHDR" {
            return Err(ThemeError::UnsafeAsset("duplicate PNG IHDR chunk".into()));
        } else if ctype == b"IEND" {
            if len != 0 { return Err(ThemeError::UnsafeAsset("PNG IEND chunk must be empty".into())); }
            if crc_end != bytes.len() { return Err(ThemeError::UnsafeAsset("trailing data after PNG IEND".into())); }
            saw_iend = true;
        }
        pos = crc_end;
        chunk_idx += 1;
        if saw_iend { break; }
    }
    if !saw_ihdr || !saw_iend { return Err(ThemeError::UnsafeAsset("PNG missing IHDR or IEND".into())); }
    Ok(())
}

/// Validates WebP `RIFF` size and `VP8`/`VP8L`/`VP8X` dimensions (`<= 4096`, `<= 16M` pixels).
pub(super) fn validate_webp(bytes: &[u8]) -> Result<(), ThemeError> {
    if bytes.len() < 20 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err(ThemeError::UnsafeAsset("invalid RIFF/WEBP header".into()));
    }
    let riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if riff_size != bytes.len() - 8 {
        return Err(ThemeError::UnsafeAsset("WebP RIFF size mismatch".into()));
    }
    let tag = &bytes[12..16];
    let csz = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    let end = 20usize.checked_add(csz).ok_or_else(|| ThemeError::UnsafeAsset("WebP chunk overflow".into()))?;
    if end > bytes.len() { return Err(ThemeError::UnsafeAsset("truncated WebP chunk".into())); }
    let data = &bytes[20..end];
    let (w, h) = match tag {
        b"VP8X" if data.len() >= 10 => (
            1 + (u32::from(data[4]) | (u32::from(data[5]) << 8) | (u32::from(data[6]) << 16)),
            1 + (u32::from(data[7]) | (u32::from(data[8]) << 8) | (u32::from(data[9]) << 16)),
        ),
        b"VP8 " if data.len() >= 10 && (data[0] & 1) == 0 && &data[3..6] == &[0x9D, 0x01, 0x2A] => (
            u32::from(u16::from_le_bytes([data[6], data[7]]) & 0x3FFF),
            u32::from(u16::from_le_bytes([data[8], data[9]]) & 0x3FFF),
        ),
        b"VP8L" if data.len() >= 5 && data[0] == 0x2F => {
            let bits = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
            (1 + (bits & 0x3FFF), 1 + ((bits >> 14) & 0x3FFF))
        }
        _ => return Err(ThemeError::UnsafeAsset("unsupported or malformed WebP bitstream".into())),
    };
    check_dims(w, h, "WebP")
}

/// Validates WOFF2 signature, exact `length`, `reserved == 0`, `numTables > 0`, and `totalSfntSize`.
pub(super) fn validate_woff2(bytes: &[u8]) -> Result<(), ThemeError> {
    if bytes.len() < WOFF2_HEADER_LEN || &bytes[..4] != b"wOF2" {
        return Err(ThemeError::UnsafeAsset("invalid wOF2 header".into()));
    }
    let declared_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if declared_len != bytes.len() {
        return Err(ThemeError::UnsafeAsset("WOFF2 length field mismatch".into()));
    }
    let num_tables = u16::from_be_bytes([bytes[12], bytes[13]]);
    let reserved = u16::from_be_bytes([bytes[14], bytes[15]]);
    let total_sfnt = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let comp_size = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) as usize;
    if num_tables == 0 || reserved != 0 {
        return Err(ThemeError::UnsafeAsset("invalid WOFF2 table count or reserved field".into()));
    }
    if total_sfnt == 0 || total_sfnt > MAX_WOFF2_SFNT_BYTES {
        return Err(ThemeError::UnsafeAsset("WOFF2 totalSfntSize exceeds 4 MiB cap".into()));
    }
    if comp_size > bytes.len() - WOFF2_HEADER_LEN {
        return Err(ThemeError::UnsafeAsset("WOFF2 totalCompressedSize exceeds file bounds".into()));
    }
    Ok(())
}
