//! Zero-allocation basename extraction and SWAR/FNV-1a case-insensitive hashing.

use crate::lowlevel::bits::to_ascii_lower_swar;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Branchless ASCII lowercase fold.
#[inline(always)]
pub(crate) const fn ascii_lower(b: u8) -> u8 {
    let is_upper = ((b >= b'A') & (b <= b'Z')) as u8;
    b | (is_upper << 5)
}

/// Extracts the filename after the last `\` or `/` without allocating.
/// On Windows, also strips NTFS alternate data stream (`:`) suffixes and trailing `.`/spaces.
#[inline]
pub(crate) fn extract_basename(raw: &str) -> &[u8] {
    let b = raw.trim().as_bytes();
    let mut i = b.len();
    let mut name = b;
    while i > 0 {
        i -= 1;
        if b[i] == b'\\' || b[i] == b'/' {
            name = &b[i + 1..];
            break;
        }
    }
    #[cfg(windows)]
    {
        if let Some(colon) = name.iter().position(|&c| c == b':') {
            name = &name[..colon];
        }
        while let Some(&last) = name.last() {
            if last == b'.' || last == b' ' { name = &name[..name.len() - 1]; } else { break; }
        }
    }
    name
}

/// Computes 64-bit FNV-1a over ASCII-lowercased bytes.
#[inline]
pub(crate) fn fnv1a_lower(bytes: &[u8]) -> u64 {
    let mut h = FNV_OFFSET;
    for &b in bytes {
        h ^= ascii_lower(b) as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// Compares a pre-lowercased slice against a raw slice ASCII case-insensitively.
#[inline]
pub(crate) fn eq_lower(stored_lower: &[u8], raw: &[u8]) -> bool {
    if stored_lower.len() != raw.len() {
        return false;
    }
    let mut i = 0;
    while i < raw.len() {
        if stored_lower[i] != ascii_lower(raw[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Allocates a compact SWAR-lowercased boxed byte slice for table storage.
pub(crate) fn to_lower_box(raw: &[u8]) -> Box<[u8]> {
    let mut out = raw.to_vec();
    to_ascii_lower_swar(&mut out);
    out.into_boxed_slice()
}
