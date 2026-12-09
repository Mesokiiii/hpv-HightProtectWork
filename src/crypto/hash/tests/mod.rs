//! Official NIST FIPS 202 / SP 800-185, BLAKE3, and SIMD differential parity test suites.

mod test_blake3;
mod test_keccak;
mod test_kmac;
mod test_simd_blake3;
mod test_simd_hash;

/// Converts a byte slice into a lowercase hexadecimal `String` for vector assertions.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
