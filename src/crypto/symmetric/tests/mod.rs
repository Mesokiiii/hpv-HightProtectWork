//! Unit tests and official RFC/NIST test vectors for `crypto::symmetric`.

mod test_aes_gcm;
mod test_chacha;
mod test_chacha_simd;
mod test_poly1305_edge;

/// Decodes a lowercase/uppercase hex string (ignoring whitespace) into bytes.
pub(super) fn from_hex(s: &str) -> Vec<u8> {
    let hex: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(hex.len() % 2, 0, "odd hex length");
    let nibble = |b: u8| match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte"),
    };
    hex.chunks_exact(2).map(|c| (nibble(c[0]) << 4) | nibble(c[1])).collect()
}

/// Decodes a fixed-size hex array `[u8; N]`.
pub(super) fn from_hex_arr<const N: usize>(s: &str) -> [u8; N] {
    let v = from_hex(s);
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    out
}
