//! SFX ZIP entry filename validation (Windows reserved names, traversal), CRC32, and LE helpers.

pub fn validate_entry_name(name: &str) -> Result<(), String> {
    let chars_ok = !name.is_empty()
        && name != "."
        && !name.contains("..")
        && !name.ends_with('.')
        && !name.ends_with(' ')
        && name.bytes().all(|b| (0x20..=0x7E).contains(&b) && !matches!(b, b'/' | b'\\' | b':'));
    if !chars_ok {
        return Err(format!("unsafe ZIP entry name rejected: {name:?}"));
    }
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    if is_windows_reserved_name(stem) {
        return Err(format!("Windows reserved device name rejected: {name:?}"));
    }
    Ok(())
}

fn is_windows_reserved_name(stem: &str) -> bool {
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub(super) fn crc32(data: &[u8]) -> u32 {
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

pub(super) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 { diff |= a[i] ^ b[i]; }
    std::hint::black_box(diff) == 0
}

pub(super) fn u16_le(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o], b[o + 1]]) }
pub(super) fn u32_le(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }
pub(super) fn u64_le(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }
