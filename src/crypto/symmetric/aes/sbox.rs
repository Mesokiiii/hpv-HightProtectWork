//! Constant-time bitsliced AES S-Box over GF(2^8) (zero secret-dependent table lookups).
//!
//! Computes multiplicative inversion `x^254` in `GF(2)[x]/(x^8 + x^4 + x^3 + x + 1)`
//! followed by the FIPS 197 affine transformation across up to 16 parallel bit-planes.

/// Bitsliced squaring in GF(2^8) mod `x^8 + x^4 + x^3 + x + 1` (16 lanes in parallel).
#[inline(always)]
fn gf_sq(a: [u16; 8]) -> [u16; 8] {
    [
        a[0] ^ a[4] ^ a[6],
        a[4] ^ a[6] ^ a[7],
        a[1] ^ a[5],
        a[4] ^ a[5] ^ a[6] ^ a[7],
        a[2] ^ a[4] ^ a[7],
        a[5] ^ a[6],
        a[3] ^ a[5],
        a[6] ^ a[7],
    ]
}

/// Bitsliced multiplication in GF(2^8) mod `x^8 + x^4 + x^3 + x + 1` via Horner's method.
#[inline(always)]
fn gf_mul(a: [u16; 8], b: [u16; 8]) -> [u16; 8] {
    let mut p = [0u16; 8];
    let mut idx = 7usize;
    loop {
        let hi = p[7];
        p[7] = p[6];
        p[6] = p[5];
        p[5] = p[4];
        p[4] = p[3] ^ hi;
        p[3] = p[2] ^ hi;
        p[2] = p[1];
        p[1] = p[0] ^ hi;
        p[0] = hi;

        let m = b[idx];
        let mut k = 0;
        while k < 8 {
            p[k] ^= a[k] & m;
            k += 1;
        }
        if idx == 0 {
            break;
        }
        idx -= 1;
    }
    p
}

/// Bitsliced AES S-Box on 16 parallel lanes: `affine(x^254)` in GF(2^8).
#[inline(always)]
fn sbox_planes(x: [u16; 8]) -> [u16; 8] {
    let x2 = gf_sq(x);
    let x3 = gf_mul(x2, x);
    let x6 = gf_sq(x3);
    let x12 = gf_sq(x6);
    let x15 = gf_mul(x12, x3);
    let x30 = gf_sq(x15);
    let x60 = gf_sq(x30);
    let x120 = gf_sq(x60);
    let x240 = gf_sq(x120);
    let x252 = gf_mul(x240, x12);
    let b = gf_mul(x252, x2);

    // FIPS 197 affine transform: y_i = b_i ^ b_{i+4} ^ b_{i+5} ^ b_{i+6} ^ b_{i+7} ^ c_i (c = 0x63)
    [
        !(b[0] ^ b[4] ^ b[5] ^ b[6] ^ b[7]),
        !(b[1] ^ b[5] ^ b[6] ^ b[7] ^ b[0]),
        b[2] ^ b[6] ^ b[7] ^ b[0] ^ b[1],
        b[3] ^ b[7] ^ b[0] ^ b[1] ^ b[2],
        b[4] ^ b[0] ^ b[1] ^ b[2] ^ b[3],
        !(b[5] ^ b[1] ^ b[2] ^ b[3] ^ b[4]),
        !(b[6] ^ b[2] ^ b[3] ^ b[4] ^ b[5]),
        b[7] ^ b[3] ^ b[4] ^ b[5] ^ b[6],
    ]
}

/// Applies the bitsliced AES S-Box in-place to `bytes` (length <= 16).
#[inline(always)]
fn sub_lanes(bytes: &mut [u8]) {
    let mut planes = [0u16; 8];
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i] as u16;
        let mut bit = 0;
        while bit < 8 {
            planes[bit] |= ((b >> bit) & 1) << i;
            bit += 1;
        }
        i += 1;
    }
    let out = sbox_planes(planes);
    let mut j = 0;
    while j < bytes.len() {
        let mut val = 0u8;
        let mut bit = 0;
        while bit < 8 {
            val |= (((out[bit] >> j) & 1) as u8) << bit;
            bit += 1;
        }
        bytes[j] = val;
        j += 1;
    }
}

/// Evaluates the AES S-Box on a single byte in constant time without table lookups.
#[inline]
pub fn sbox_ct(x: u8) -> u8 {
    let mut b = [x];
    sub_lanes(&mut b);
    b[0]
}

/// Applies the constant-time bitsliced AES SubBytes transformation to all 16 bytes simultaneously.
#[inline]
pub fn sub_bytes_ct(state: &mut [u8; 16]) {
    sub_lanes(state);
}

/// Applies constant-time bitsliced SubWord across all 4 bytes of a big-endian 32-bit word.
#[inline]
pub(crate) fn sub_word_ct(word: u32) -> u32 {
    let mut b = word.to_be_bytes();
    sub_lanes(&mut b);
    u32::from_be_bytes(b)
}
