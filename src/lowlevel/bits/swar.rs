//! SWAR (`u64` SIMD Within A Register) byte search, ASCII transform, and bit helpers.

use super::endian::{load_u64_le, store_u64_le};

const LO_BYTES: u64 = 0x0101_0101_0101_0101;
const HI_BYTES: u64 = 0x8080_8080_8080_8080;
const ASCII_LO_MASK: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// Replicates byte `b` across all 8 lanes of a `u64`.
#[inline(always)]
pub const fn splat_u8(b: u8) -> u64 {
    (b as u64).wrapping_mul(LO_BYTES)
}

/// Sets bit 7 (`0x80`) in every lane of `word` equal to `0x00`, clearing all other bits.
#[inline(always)]
pub const fn has_zero_byte(word: u64) -> u64 {
    word.wrapping_sub(LO_BYTES) & !word & HI_BYTES
}

/// Sets bit 7 (`0x80`) in every lane of `word` equal to `needle`.
#[inline(always)]
pub const fn has_byte(word: u64, needle: u8) -> u64 {
    has_zero_byte(word ^ splat_u8(needle))
}

/// Finds the first index of `needle` in `haystack` using 8-byte SWAR scanning.
#[inline]
pub fn find_byte_swar(haystack: &[u8], needle: u8) -> Option<usize> {
    let mask = splat_u8(needle);
    let (mut i, len) = (0usize, haystack.len());
    while i + 8 <= len {
        let hit = has_zero_byte(load_u64_le(&haystack[i..i + 8]) ^ mask);
        if hit != 0 {
            return Some(i + (hit.trailing_zeros() >> 3) as usize);
        }
        i += 8;
    }
    while i < len {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Counts occurrences of `needle` in `haystack` using 8-byte SWAR scanning.
#[inline]
pub fn count_byte_swar(haystack: &[u8], needle: u8) -> usize {
    let mask = splat_u8(needle);
    let (mut count, mut i, len) = (0usize, 0usize, haystack.len());
    while i + 8 <= len {
        count += has_zero_byte(load_u64_le(&haystack[i..i + 8]) ^ mask).count_ones() as usize;
        i += 8;
    }
    while i < len {
        count += usize::from(haystack[i] == needle);
        i += 1;
    }
    count
}

/// Lowercases ASCII `'A'..='Z'` in-place; leaves all other bytes (incl. UTF-8 >= 0x80) untouched.
#[inline]
pub fn to_ascii_lower_swar(buf: &mut [u8]) {
    const ADD_A: u64 = splat_u8(0x80 - b'A');
    const ADD_Z: u64 = splat_u8(0x80 - (b'Z' + 1));
    let (mut i, len) = (0usize, buf.len());
    while i + 8 <= len {
        let word = load_u64_le(&buf[i..i + 8]);
        let lo = word & ASCII_LO_MASK;
        let ge_a = lo.wrapping_add(ADD_A);
        let gt_z = lo.wrapping_add(ADD_Z);
        let upper_hi = (!word) & ge_a & (!gt_z) & HI_BYTES;
        store_u64_le(&mut buf[i..i + 8], word | (upper_hi >> 2));
        i += 8;
    }
    while i < len {
        let b = buf[i];
        buf[i] = b | (u8::from(b >= b'A' && b <= b'Z') << 5);
        i += 1;
    }
}

/// Returns `true` if all bytes in `data` are 7-bit ASCII (`< 0x80`).
#[inline]
pub fn is_ascii_swar(data: &[u8]) -> bool {
    let (mut i, len) = (0usize, data.len());
    while i + 8 <= len {
        if (load_u64_le(&data[i..i + 8]) & HI_BYTES) != 0 {
            return false;
        }
        i += 8;
    }
    while i < len {
        if (data[i] & 0x80) != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// Population count of a `u64`.
#[inline(always)]
pub const fn popcnt_u64(x: u64) -> u32 { x.count_ones() }

/// Population count of a `u32`.
#[inline(always)]
pub const fn popcnt_u32(x: u32) -> u32 { x.count_ones() }

/// Count trailing zeros of a `u64`.
#[inline(always)]
pub const fn ctz_u64(x: u64) -> u32 { x.trailing_zeros() }

/// Count leading zeros of a `u64`.
#[inline(always)]
pub const fn clz_u64(x: u64) -> u32 { x.leading_zeros() }

/// Counts total set bits across a byte slice using 8-byte word chunks.
#[inline]
pub fn popcnt_bytes(data: &[u8]) -> usize {
    let (mut total, mut i, len) = (0usize, 0usize, data.len());
    while i + 8 <= len {
        total += load_u64_le(&data[i..i + 8]).count_ones() as usize;
        i += 8;
    }
    while i < len {
        total += data[i].count_ones() as usize;
        i += 1;
    }
    total
}
