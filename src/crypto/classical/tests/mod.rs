//! Unit tests for `fe25519` field arithmetic and RFC 7748 X25519.

mod test_adx_asm;
mod test_bmi2_parity;
mod test_fe25519;
mod test_x25519;

/// Parse a 64-character hex string into a 32-byte array.
pub(super) fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    assert_eq!(b.len(), 64, "expected 64 hex chars");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("invalid hex byte"),
    }
}
