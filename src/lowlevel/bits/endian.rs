//! Branchless little-endian/big-endian loads, stores, and bit rotations.

/// Loads a little-endian `u16` from the first 2 bytes of `src`.
#[inline(always)]
pub const fn load_u16_le(src: &[u8]) -> u16 {
    u16::from_le_bytes([src[0], src[1]])
}

/// Loads a big-endian `u16` from the first 2 bytes of `src`.
#[inline(always)]
pub const fn load_u16_be(src: &[u8]) -> u16 {
    u16::from_be_bytes([src[0], src[1]])
}

/// Loads a little-endian `u32` from the first 4 bytes of `src`.
#[inline(always)]
pub const fn load_u32_le(src: &[u8]) -> u32 {
    u32::from_le_bytes([src[0], src[1], src[2], src[3]])
}

/// Loads a big-endian `u32` from the first 4 bytes of `src`.
#[inline(always)]
pub const fn load_u32_be(src: &[u8]) -> u32 {
    u32::from_be_bytes([src[0], src[1], src[2], src[3]])
}

/// Loads a little-endian `u64` from the first 8 bytes of `src`.
#[inline(always)]
pub const fn load_u64_le(src: &[u8]) -> u64 {
    u64::from_le_bytes([
        src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
    ])
}

/// Loads a big-endian `u64` from the first 8 bytes of `src`.
#[inline(always)]
pub const fn load_u64_be(src: &[u8]) -> u64 {
    u64::from_be_bytes([
        src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
    ])
}

/// Loads a little-endian `u128` from the first 16 bytes of `src`.
#[inline(always)]
pub const fn load_u128_le(src: &[u8]) -> u128 {
    u128::from_le_bytes([
        src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
    ])
}

/// Loads a big-endian `u128` from the first 16 bytes of `src`.
#[inline(always)]
pub const fn load_u128_be(src: &[u8]) -> u128 {
    u128::from_be_bytes([
        src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
    ])
}

/// Stores a `u16` in little-endian order into the first 2 bytes of `dst`.
#[inline(always)]
pub fn store_u16_le(dst: &mut [u8], val: u16) {
    dst[..2].copy_from_slice(&val.to_le_bytes());
}

/// Stores a `u16` in big-endian order into the first 2 bytes of `dst`.
#[inline(always)]
pub fn store_u16_be(dst: &mut [u8], val: u16) {
    dst[..2].copy_from_slice(&val.to_be_bytes());
}

/// Stores a `u32` in little-endian order into the first 4 bytes of `dst`.
#[inline(always)]
pub fn store_u32_le(dst: &mut [u8], val: u32) {
    dst[..4].copy_from_slice(&val.to_le_bytes());
}

/// Stores a `u32` in big-endian order into the first 4 bytes of `dst`.
#[inline(always)]
pub fn store_u32_be(dst: &mut [u8], val: u32) {
    dst[..4].copy_from_slice(&val.to_be_bytes());
}

/// Stores a `u64` in little-endian order into the first 8 bytes of `dst`.
#[inline(always)]
pub fn store_u64_le(dst: &mut [u8], val: u64) {
    dst[..8].copy_from_slice(&val.to_le_bytes());
}

/// Stores a `u64` in big-endian order into the first 8 bytes of `dst`.
#[inline(always)]
pub fn store_u64_be(dst: &mut [u8], val: u64) {
    dst[..8].copy_from_slice(&val.to_be_bytes());
}

/// Stores a `u128` in little-endian order into the first 16 bytes of `dst`.
#[inline(always)]
pub fn store_u128_le(dst: &mut [u8], val: u128) {
    dst[..16].copy_from_slice(&val.to_le_bytes());
}

/// Stores a `u128` in big-endian order into the first 16 bytes of `dst`.
#[inline(always)]
pub fn store_u128_be(dst: &mut [u8], val: u128) {
    dst[..16].copy_from_slice(&val.to_be_bytes());
}

/// Rotates a 32-bit word left by `n` bits.
#[inline(always)]
pub const fn rotl32(x: u32, n: u32) -> u32 {
    x.rotate_left(n)
}

/// Rotates a 32-bit word right by `n` bits.
#[inline(always)]
pub const fn rotr32(x: u32, n: u32) -> u32 {
    x.rotate_right(n)
}

/// Rotates a 64-bit word left by `n` bits.
#[inline(always)]
pub const fn rotl64(x: u64, n: u32) -> u64 {
    x.rotate_left(n)
}

/// Rotates a 64-bit word right by `n` bits.
#[inline(always)]
pub const fn rotr64(x: u64, n: u32) -> u64 {
    x.rotate_right(n)
}
