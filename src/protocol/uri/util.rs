//! Deterministic profile ID hashing, secret zeroization, and ASCII helpers.

pub use crate::lowlevel::zeroize_bytes;

/// Wipes a `String`'s backing UTF-8 buffer with zeroes before clearing its length.
#[inline]
pub fn zeroize_string(s: &mut String) {
    // SAFETY: writing all 0x00 bytes maintains valid UTF-8 before `clear()`.
    unsafe { zeroize_bytes(s.as_bytes_mut()) };
    s.clear();
}

/// Allocation-free ASCII case-insensitive equality check.
#[inline]
pub fn ascii_eq_ignore_case(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Computes a deterministic 16-char lowercase hex FNV-1a 64-bit fingerprint.
pub fn fnv1a_hex_id(fields: &[&[u8]]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for field in fields {
        for &b in *field {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0xFF;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 16];
    for i in 0..16 {
        buf[i] = HEX[((h >> ((15 - i) * 4)) & 0xF) as usize];
    }
    // SAFETY: `HEX` contains strictly valid ASCII characters.
    unsafe { core::str::from_utf8_unchecked(&buf) }.to_owned()
}
